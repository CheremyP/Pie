import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";

const APP_NAME = "pie";
const LEGACY_APP_NAME = "omp";

export async function initXdg(): Promise<void> {
	if (process.platform !== "linux" && process.platform !== "darwin") {
		console.error("XDG directory setup is only supported on Linux and macOS.");
		process.exit(1);
	}

	const dataHome = process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local/share");
	const stateHome = process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local/state");
	const cacheHome = process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");

	const homes = [dataHome, stateHome, cacheHome];

	for (const home of homes) {
		const dir = path.join(home, APP_NAME);
		const legacy = path.join(home, LEGACY_APP_NAME);
		let legacyExists = false;
		try {
			legacyExists = (await fs.stat(legacy)).isDirectory();
		} catch {
			legacyExists = false;
		}
		let currentExists = false;
		try {
			currentExists = (await fs.stat(dir)).isDirectory();
		} catch {
			currentExists = false;
		}
		// An empty new tree must not hide state already living under omp/.
		if (!currentExists && legacyExists) {
			console.log(`Using existing ${legacy.replace(os.homedir(), "~")}`);
			continue;
		}
		await fs.mkdir(dir, { recursive: true });
		console.log(`Created ${dir.replace(os.homedir(), "~")}`);
	}

	console.log("\nXDG directories initialized.");
	console.log("Ensure XDG_DATA_HOME, XDG_STATE_HOME, and XDG_CACHE_HOME");
	console.log("are set in your shell profile for pie to use them.");
}
