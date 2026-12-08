/**
 * The Pie brand mark: a cherry-pie pixel grid painted as terminal half-blocks
 * and as the PNG the native welcome and setup surfaces show.
 */
import { deflateSync } from "node:zlib";
import type { NativeNode } from "../native/node";
import { nativeImageNode } from "../native/blobs";
import { TERMINAL } from "../terminal-capabilities";

/** User-facing wordmark beside the mark. */
export const BRAND_WORDMARK = "Pie";

/** Flat artwork colors, keyed by the grid characters below. */
const PALETTE: Record<string, string> = {
	o: "#F4900C", // crust rim
	d: "#A0041E", // filling
	r: "#BE1931", // cherries
	y: "#FFCC4D", // lattice
};

/**
 * Palette-indexed pixels of the cherry-pie slice, cropped flush to the artwork.
 * Two pixel rows make one terminal line (half blocks).
 */
const PIXELS: readonly string[] = [
	".....oo............",
	"...yyyooooo........",
	"...yyyooyyoooo.....",
	"...yyyyyyyyyyooo...",
	"..yyyyyyyyyyyyooo..",
	"..oooyyyoooyyyoooo.",
	"..oooyyyyyyyyyyyyyo",
	".yyyyyyyyyyyyyooooo",
	".yyyyyoyyyooooordro",
	".yyyyoooooorrdrrrro",
	"ooyoooorrrdrrdrrrro",
	"oorrdrrdrrrdddddroo",
	"rdrrddddrrdddrooo..",
	"rdrrdddddroooo.....",
	"rddrdroooo.........",
	"rrroooo............",
	".oo................",
	"...................",
];

/** Columns of {@link brandMarkLines}. */
export const BRAND_MARK_WIDTH = PIXELS[0]!.length;

/** Pixels on a side of one grid cell in {@link brandMarkPng}. */
const PIXEL_SCALE = 8;

const RESET = "\x1b[0m";

type ColorDepth = "truecolor" | "256";

const lineCache = new Map<ColorDepth, readonly string[]>();

function depthNow(): ColorDepth {
	return TERMINAL.trueColor ? "truecolor" : "256";
}

/** Foreground or background SGR for a palette hex. `Bun.color` emits foreground; background swaps the channel. */
function sgr(hex: string, depth: ColorDepth, background: boolean): string {
	const painted = Bun.color(hex, depth === "truecolor" ? "ansi-16m" : "ansi-256") ?? "";
	return background ? painted.replace("[38;", "[48;") : painted;
}

/**
 * The brand mark as ANSI half-block art. Each cell carries the upper pixel as
 * the foreground color and the lower one as the background. Transparent pixels
 * fall back to the terminal default.
 */
export function brandMarkLines(depth: ColorDepth = depthNow()): readonly string[] {
	const cached = lineCache.get(depth);
	if (cached) return cached;
	const fg = new Map<string, string>();
	const bg = new Map<string, string>();
	const fgOf = (ch: string): string => {
		let escape = fg.get(ch);
		if (escape === undefined) {
			escape = sgr(PALETTE[ch]!, depth, false);
			fg.set(ch, escape);
		}
		return escape;
	};
	const bgOf = (ch: string): string => {
		let escape = bg.get(ch);
		if (escape === undefined) {
			escape = sgr(PALETTE[ch]!, depth, true);
			bg.set(ch, escape);
		}
		return escape;
	};
	const lines: string[] = [];
	for (let y = 0; y < PIXELS.length; y += 2) {
		const top = PIXELS[y]!;
		const bottom = PIXELS[y + 1] ?? "";
		let line = "";
		for (let x = 0; x < BRAND_MARK_WIDTH; x++) {
			const upper = top[x] ?? ".";
			const lower = bottom[x] ?? ".";
			if (upper === "." && lower === ".") line += " ";
			else if (upper === ".") line += `${fgOf(lower)}▄${RESET}`;
			else if (lower === ".") line += `${fgOf(upper)}▀${RESET}`;
			else line += `${fgOf(upper)}${bgOf(lower)}▀${RESET}`;
		}
		lines.push(line);
	}
	lineCache.set(depth, lines);
	return lines;
}

function rgb(hex: string): readonly [number, number, number] {
	const value = Number.parseInt(hex.slice(1), 16);
	return [(value >> 16) & 255, (value >> 8) & 255, value & 255];
}

function crc32(data: Uint8Array): number {
	let crc = ~0;
	for (const byte of data) {
		crc ^= byte;
		for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
	}
	return ~crc >>> 0;
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
	const out = new Uint8Array(12 + data.length);
	const view = new DataView(out.buffer);
	view.setUint32(0, data.length);
	out[4] = type.charCodeAt(0);
	out[5] = type.charCodeAt(1);
	out[6] = type.charCodeAt(2);
	out[7] = type.charCodeAt(3);
	out.set(data, 8);
	view.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)));
	return out;
}

let pngBytes: Uint8Array | undefined;

/** RGBA PNG of the pixel grid, nearest-neighbor scaled so the native image stays blocky. */
export function brandMarkPng(): Uint8Array {
	if (pngBytes) return pngBytes;
	const width = BRAND_MARK_WIDTH * PIXEL_SCALE;
	const height = PIXELS.length * PIXEL_SCALE;
	const raw = new Uint8Array((width * 4 + 1) * height);
	const colors = new Map<string, readonly [number, number, number]>();
	for (const [ch, hex] of Object.entries(PALETTE)) colors.set(ch, rgb(hex));
	for (let y = 0; y < PIXELS.length; y++) {
		const row = PIXELS[y]!;
		for (let sy = 0; sy < PIXEL_SCALE; sy++) {
			const at = (y * PIXEL_SCALE + sy) * (width * 4 + 1);
			raw[at] = 0;
			for (let x = 0; x < BRAND_MARK_WIDTH; x++) {
				const color = colors.get(row[x] ?? ".");
				for (let sx = 0; sx < PIXEL_SCALE; sx++) {
					const pixel = at + 1 + (x * PIXEL_SCALE + sx) * 4;
					if (!color) continue;
					raw[pixel] = color[0];
					raw[pixel + 1] = color[1];
					raw[pixel + 2] = color[2];
					raw[pixel + 3] = 255;
				}
			}
		}
	}
	const ihdr = new Uint8Array(13);
	const header = new DataView(ihdr.buffer);
	header.setUint32(0, width);
	header.setUint32(4, height);
	ihdr[8] = 8;
	ihdr[9] = 6;
	const signature = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
	const chunks = [
		pngChunk("IHDR", ihdr),
		pngChunk("IDAT", new Uint8Array(deflateSync(raw))),
		pngChunk("IEND", new Uint8Array()),
	];
	const size = signature.length + chunks.reduce((sum, chunk) => sum + chunk.length, 0);
	const png = new Uint8Array(size);
	png.set(signature, 0);
	let offset = signature.length;
	for (const chunk of chunks) {
		png.set(chunk, offset);
		offset += chunk.length;
	}
	pngBytes = png;
	return png;
}

/** Native `image` of {@link brandMarkPng}. `widthPx` is the drawn width; height keeps the grid's aspect. */
export function brandMarkNode(role: string, key: string, widthPx = BRAND_MARK_WIDTH * PIXEL_SCALE): NativeNode {
	const heightPx = Math.round((widthPx * PIXELS.length) / BRAND_MARK_WIDTH);
	return nativeImageNode(brandMarkPng(), "image/png", { alt: BRAND_WORDMARK, role, w: widthPx, h: heightPx }, key);
}
