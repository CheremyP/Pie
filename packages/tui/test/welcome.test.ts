import { inflateSync } from "node:zlib";
import { afterEach, beforeAll, describe, expect, it, vi } from "bun:test";
import { pickWeightedTip, WelcomeComponent } from "@oh-my-pi/pi-tui/prompt/welcome";
import { initTheme, theme } from "@oh-my-pi/pi-tui/theme";
import { visibleWidth } from "@oh-my-pi/pi-tui";
import { BRAND_MARK_WIDTH, BRAND_WORDMARK, brandMarkLines, brandMarkPng } from "../src/prompt/logo";

describe("WelcomeComponent", () => {
	beforeAll(async () => {
		await initTheme(false);
	});

	afterEach(() => {
		vi.restoreAllMocks();
	});

	it("natively sets the version under the Pie wordmark beside the pie mark", () => {
		const tree = new WelcomeComponent("18.4.12").describe({} as never);
		expect(tree.c?.[0]).toMatchObject({
			key: "lockup",
			p: { role: "omp.welcome.lockup" },
			c: [
				{
					k: "image",
					key: "logo",
					p: { role: "omp.welcome.logo", alt: BRAND_WORDMARK, blob: expect.any(String) },
				},
				{
					k: "col",
					p: { role: "omp.welcome.mark" },
					c: [
						{ p: { role: "omp.welcome.wordmark", spans: [{ t: BRAND_WORDMARK }] } },
						{ p: { role: "omp.welcome.version", spans: [{ t: "v18.4.12" }] } },
					],
				},
			],
		});
		const image = tree.c?.[0] && "c" in tree.c[0] ? tree.c[0].c?.[0] : undefined;
		const props = image && "p" in image ? (image.p as { blob?: string; builtin?: string }) : undefined;
		expect(props?.builtin).toBeUndefined();
		const owned = props ? ownedPng(props) : undefined;
		expect(owned?.[0]).toBe(137);
		expect(props?.blob).toEqual(new Bun.CryptoHasher("sha256").update(owned ?? new Uint8Array()).digest("hex"));
	});

	it("selects standard tip when preset is not unicode", () => {
		vi.spyOn(theme, "getSymbolPreset").mockReturnValue("nerd");

		const welcome = new WelcomeComponent("1.0.0");
		expect(welcome.tip).not.toBe("Please use nerdfont 😭.");
		expect(welcome.tip).toBeDefined();
	});

	it("selects nerdfont tip with 10% probability under unicode preset", () => {
		vi.spyOn(theme, "getSymbolPreset").mockReturnValue("unicode");

		// 9% chance => selects special tip
		vi.spyOn(Math, "random").mockReturnValue(0.09);
		const welcomeSpecial = new WelcomeComponent("1.0.0");
		expect(welcomeSpecial.tip).toBe("Please use nerdfont 😭.");

		// 10% chance => selects regular tip
		vi.spyOn(Math, "random").mockReturnValue(0.1);
		const welcomeRegular = new WelcomeComponent("1.0.0");
		expect(welcomeRegular.tip).not.toBe("Please use nerdfont 😭.");
		expect(welcomeRegular.tip).toBeDefined();
	});

	it("weights [NEW] tips above ordinary tips in selection", () => {
		// Data-independent: tips.txt may legitimately carry zero "[NEW]" tips, so
		// exercise the weighting contract on a synthetic list.
		const tips = ["plain one", "shiny thing [NEW]", "plain two"] as const;

		const counts = new Map<string, number>();
		const samples = 10_000;
		for (let i = 0; i < samples; i++) {
			const tip = pickWeightedTip(tips, (i + 0.5) / samples); // sweep the selection domain uniformly
			counts.set(tip, (counts.get(tip) ?? 0) + 1);
		}

		let newMax = 0;
		let ordinaryMax = 0;
		for (const [tip, count] of counts) {
			if (/\[NEW\]\s*$/.test(tip)) newMax = Math.max(newMax, count);
			else ordinaryMax = Math.max(ordinaryMax, count);
		}

		// A "[NEW]" tip carries a >1 weight, so it covers strictly more of the
		// uniform selection domain than any single ordinary tip.
		expect(newMax).toBeGreaterThan(0);
		expect(newMax).toBeGreaterThan(ordinaryMax);
		expect(pickWeightedTip([], 0.5)).toBe("");
	});

	it("centers the lockup and every tip line in the terminal width", () => {
		const columns = 140;
		const rows = new WelcomeComponent("1.0.0").render(columns).map(row => Bun.stripANSI(row).trimEnd());
		const indent = (row: string) => visibleWidth(row) - visibleWidth(row.trimStart());
		const expectCentered = (left: number, right: number) => expect(Math.abs(left - right)).toBeLessThanOrEqual(1);

		// The lockup is one block: its widest row (the mark beside the version) centers.
		const lockup = rows.filter(row => row.includes(BRAND_WORDMARK) || row.includes("▀") || row.includes("▄"));
		const widest = lockup.reduce((best, row) => (visibleWidth(row) > visibleWidth(best) ? row : best));
		expectCentered(indent(widest), columns - visibleWidth(widest));

		// Each tip line centers on its own.
		const below = rows.slice(rows.findIndex(row => row.includes("Tip: "))).filter(row => row.length > 0);
		expect(below.length).toBeGreaterThanOrEqual(1);
		for (const row of below) expectCentered(indent(row), columns - visibleWidth(row));
	});

	it("drops the tip below 50 columns", () => {
		const text = (columns: number) => Bun.stripANSI(new WelcomeComponent("1.0.0").render(columns).join("\n"));
		expect(text(50)).toContain("Tip: ");
		expect(text(49)).not.toContain("Tip: ");
		expect(text(49)).toContain("v1.0.0");
	});

	it("sets the version under the wordmark while the lockup fits, else keeps the logo alone", () => {
		const rows = (columns: number) => new WelcomeComponent("1.0.0").render(columns).map(row => Bun.stripANSI(row));

		// The lockup needs the mark, a 4-column gap, and the version inside the 2-column margin.
		const fits = rows(BRAND_MARK_WIDTH + 12);
		const word = fits.find(row => row.includes(BRAND_WORDMARK));
		const version = fits.find(row => row.includes("v1.0.0"));
		expect(fits.some(row => row.includes("▀"))).toBe(true);
		expect(version?.indexOf("v1.0.0")).toBe(word?.indexOf(BRAND_WORDMARK));

		const narrow = rows(BRAND_MARK_WIDTH + 11).join("\n");
		expect(narrow).toContain("▀");
		expect(narrow).not.toContain(BRAND_WORDMARK);
		expect(narrow).not.toContain("v1.0.0");
	});

	it("paints the cherry-pie grid at full width, and the native PNG keeps a crust pixel", () => {
		for (const depth of ["truecolor", "256"] as const) {
			const lines = brandMarkLines(depth);
			expect(lines).toHaveLength(9);
			expect(lines.map(line => visibleWidth(line))).toEqual(Array(lines.length).fill(BRAND_MARK_WIDTH));
		}
		const png = brandMarkPng();
		const { width, height, rgba } = decodePng(png);
		expect({ width, height }).toEqual({ width: BRAND_MARK_WIDTH * 8, height: 18 * 8 });
		// First grid row ".....oo..." — column 5 is crust (#F4900C); column 0 is empty.
		const crust = 5 * 8 * 4;
		expect([rgba[crust], rgba[crust + 1], rgba[crust + 2], rgba[crust + 3]]).toEqual([244, 144, 12, 255]);
		expect(rgba[3]).toBe(0);
	});
});

/** PNG bytes owned by an image node (the symbol the native backend uploads). */
function ownedPng(props: object): Uint8Array | undefined {
	for (const sym of Object.getOwnPropertySymbols(props)) {
		const value = (props as Record<symbol, { mime?: string; bytes?: Uint8Array }>)[sym];
		if (value?.mime === "image/png" && value.bytes instanceof Uint8Array) return value.bytes;
	}
	return undefined;
}

/** Inflate a brand-mark PNG (filter 0, one IDAT) so the test can read a pixel. */
function decodePng(png: Uint8Array): { width: number; height: number; rgba: Uint8Array } {
	let offset = 8;
	let width = 0;
	let height = 0;
	const idat: Uint8Array[] = [];
	while (offset + 8 <= png.length) {
		const view = new DataView(png.buffer, png.byteOffset + offset, 8);
		const length = view.getUint32(0);
		const type = String.fromCharCode(png[offset + 4]!, png[offset + 5]!, png[offset + 6]!, png[offset + 7]!);
		const data = png.subarray(offset + 8, offset + 8 + length);
		if (type === "IHDR") {
			const header = new DataView(data.buffer, data.byteOffset, data.byteLength);
			width = header.getUint32(0);
			height = header.getUint32(4);
		} else if (type === "IDAT") idat.push(data);
		offset += 12 + length;
	}
	const compressed = new Uint8Array(idat.reduce((sum, part) => sum + part.length, 0));
	let at = 0;
	for (const part of idat) {
		compressed.set(part, at);
		at += part.length;
	}
	const raw = inflateSync(compressed);
	const rgba = new Uint8Array(width * height * 4);
	const stride = width * 4 + 1;
	for (let y = 0; y < height; y++) rgba.set(raw.subarray(y * stride + 1, (y + 1) * stride), y * width * 4);
	return { width, height, rgba };
}
