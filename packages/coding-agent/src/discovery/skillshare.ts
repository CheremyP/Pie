/**
 * Skillshare Provider
 *
 * Loads registry skills pinned by `skills.lock.json` from the unpacked store
 * (`<config>/skillshare/@scope/name/<version>/`). Project locks are found by
 * walking up from cwd (closest first; `.pie`, then `.omp`, then `.pi`); the user lock
 * lives in the agent dir. Priority 95 sits just below native (100) so authored
 * skills win name collisions.
 */
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { CONFIG_DIR_CANDIDATES, getAgentDir, isEnoent, logger, parseFrontmatter } from "@oh-my-pi/pi-utils";
import { registerProvider } from "../capability";
import { type Skill, type SkillFrontmatter, skillCapability } from "../capability/skill";
import type { LoadContext, LoadResult } from "../capability/types";
import {
	getSkillStorePath,
	parseSkillId,
	readSkillsLock,
	readStoredIntegrity,
	SKILLS_LOCK_FILE,
	type SkillsLock,
} from "../skillshare/manifest";
import { getProjectAncestorDirs } from "./builtin";
import { createSourceMeta } from "./helpers";

export const SKILLSHARE_PROVIDER_ID = "skillshare";
const PRIORITY = 95;

async function loadLockedSkill(
	id: string,
	lock: SkillsLock,
	level: "user" | "project",
	warnings: string[],
): Promise<Skill | null> {
	const entry = lock.skills[id]!;
	// Ids are validated when the lock is parsed.
	const { scope, name } = parseSkillId(id)!;
	const storeDir = getSkillStorePath(scope, name, entry.version);
	// Only a completed unpack of the locked bytes counts; anything else is restored by `pie skill update`.
	if ((await readStoredIntegrity(storeDir)) !== entry.integrity) {
		logger.debug("Skillshare skill missing from store; run `pie skill update` to restore it", {
			id,
			version: entry.version,
			storeDir,
		});
		return null;
	}
	// Canonical so `skill://` containment (checked against the realpathed root) holds when the store
	// sits behind a symlink, e.g. a dotfiles-managed ~/.omp.
	const realStoreDir = await fs.realpath(storeDir);
	const skillPath = path.join(realStoreDir, "SKILL.md");
	let text: string;
	try {
		text = await fs.readFile(skillPath, "utf8");
	} catch (error) {
		if (!isEnoent(error)) warnings.push(`Failed to read skill file: ${skillPath} (${String(error)})`);
		else logger.debug("Skillshare store dir has no SKILL.md", { id, version: entry.version, storeDir });
		return null;
	}
	const { frontmatter, body } = parseFrontmatter(text, { source: skillPath });
	if (frontmatter.enabled === false) return null;
	const rawName = frontmatter.name;
	return {
		name: typeof rawName === "string" && rawName.trim() ? rawName.trim() : name,
		path: skillPath,
		content: body,
		frontmatter: frontmatter as SkillFrontmatter,
		// Registry content is untrusted: keep `skill://` access inside the unpacked package.
		containRoot: realStoreDir,
		level,
		// Namespace by package name, not by the versioned store path.
		_source: createSourceMeta(SKILLSHARE_PROVIDER_ID, skillPath, level, `skillshare:${id}@${entry.version}`, name),
	};
}

async function loadLock(lockPath: string, level: "user" | "project", warnings: string[]): Promise<Skill[]> {
	let lock: SkillsLock;
	try {
		lock = await readSkillsLock(lockPath);
	} catch (error) {
		warnings.push(`Failed to read skills lock: ${error instanceof Error ? error.message : String(error)}`);
		return [];
	}
	const ids = Object.keys(lock.skills).sort();
	const skills = await Promise.all(ids.map(id => loadLockedSkill(id, lock, level, warnings)));
	return skills.filter((skill): skill is Skill => skill !== null);
}

/** First project lock under `dir`: `.pie`, then `.omp`, then `.pi`. */
async function projectLockPath(dir: string): Promise<string | undefined> {
	for (const name of CONFIG_DIR_CANDIDATES) {
		const lockPath = path.join(dir, name, SKILLS_LOCK_FILE);
		try {
			if ((await fs.stat(lockPath)).isFile()) return lockPath;
		} catch (error) {
			if (!isEnoent(error)) throw error;
		}
	}
	return undefined;
}

/** Load every skill pinned by project locks (closest first) and the user lock. */
export async function loadSkillshareSkills(ctx: LoadContext): Promise<LoadResult<Skill>> {
	const warnings: string[] = [];
	const projectLocks: Promise<Skill[]>[] = [];
	for await (const { dir } of getProjectAncestorDirs(ctx)) {
		const lockPath = await projectLockPath(dir);
		if (lockPath) projectLocks.push(loadLock(lockPath, "project", warnings));
	}
	const userLock = loadLock(path.join(getAgentDir(), SKILLS_LOCK_FILE), "user", warnings);
	const results = await Promise.all([...projectLocks, userLock]);
	return { items: results.flat(), warnings };
}

registerProvider<Skill>(skillCapability.id, {
	id: SKILLSHARE_PROVIDER_ID,
	displayName: "Skillshare",
	description: "Registry skills installed with `pie skill install` (skills.lock.json)",
	priority: PRIORITY,
	load: loadSkillshareSkills,
});
