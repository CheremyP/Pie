import { afterEach, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { resolveExistingConfigDir } from "../src/dirs";

const homes: string[] = [];
afterEach(() => {
	for (const home of homes.splice(0)) fs.rmSync(home, { recursive: true, force: true });
});

it("resolves an existing ~/.omp when ~/.pie is absent, and ~/.pie when both exist", () => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "pie-config-root-"));
	homes.push(home);
	fs.mkdirSync(path.join(home, ".omp"));
	expect(resolveExistingConfigDir(home)).toBe(path.join(home, ".omp"));
	fs.mkdirSync(path.join(home, ".pie"));
	expect(resolveExistingConfigDir(home)).toBe(path.join(home, ".pie"));
});
