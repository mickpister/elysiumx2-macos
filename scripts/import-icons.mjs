#!/usr/bin/env node
/**
 * Import an ElysiumX² icon pack and regenerate platform icons.
 *
 * Usage:
 *   node scripts/import-icons.mjs
 *   node scripts/import-icons.mjs --zip /path/to/elysiumx2-icons.zip
 *
 * Expected pack layout (after unzip into assets/icons/):
 *   ico/elysiumx2-black-bg.ico
 *   ico/elysiumx2-transparent.ico
 *   svg/elysiumx2-icon-black-bg.svg
 *   svg/elysiumx2-icon-transparent.svg
 *   app-icons-black-bg/elysiumx2-app-icon-{16,32,64,128,256,512}x*.png
 *   transparent/elysiumx2-icon-{16,32,64,128,256,512}x*.png
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const iconsRoot = join(root, "assets/icons");
const generated = join(iconsRoot, "generated");

function arg(name) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : null;
}

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")} failed`);
}

function unzipPack(zipPath) {
  mkdirSync(iconsRoot, { recursive: true });
  run("unzip", ["-o", zipPath, "-d", iconsRoot]);
}

function requireFile(rel) {
  const p = join(iconsRoot, rel);
  if (!existsSync(p)) throw new Error(`Missing icon pack file: ${rel}`);
  return p;
}

function resizePng(src, dest, size) {
  mkdirSync(dirname(dest), { recursive: true });
  run("ffmpeg", ["-y", "-i", src, "-vf", `scale=${size}:${size}:flags=lanczos`, dest]);
}

function padForeground(src, dest, size) {
  mkdirSync(dirname(dest), { recursive: true });
  const inner = Math.round(size * 0.66);
  const pad = Math.round((size - inner) / 2);
  run("ffmpeg", [
    "-y",
    "-i",
    src,
    "-vf",
    `scale=${inner}:${inner}:flags=lanczos,pad=${size}:${size}:${pad}:${pad}:color=0x00000000`,
    dest,
  ]);
}

function writeIcns(pngBySize, dest) {
  const types = [
    [16, "icp4"],
    [32, "icp5"],
    [64, "icp6"],
    [128, "ic07"],
    [256, "ic08"],
    [512, "ic09"],
    [1024, "ic10"],
    [32, "ic11"],
    [64, "ic12"],
    [256, "ic13"],
    [512, "ic14"],
  ];
  const chunks = [];
  for (const [size, type] of types) {
    const data = pngBySize[size];
    if (!data) continue;
    const header = Buffer.alloc(8);
    header.write(type, 0, 4, "ascii");
    header.writeUInt32BE(data.length + 8, 4);
    chunks.push(header, data);
  }
  const body = Buffer.concat(chunks);
  const file = Buffer.alloc(8 + body.length);
  file.write("icns", 0, 4, "ascii");
  file.writeUInt32BE(file.length, 4);
  body.copy(file, 8);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, file);
}

function copy(src, dest) {
  mkdirSync(dirname(dest), { recursive: true });
  copyFileSync(src, dest);
}

const zip = arg("--zip");
if (zip) unzipPack(zip);

const black512 = requireFile("app-icons-black-bg/elysiumx2-app-icon-512x512.png");
const clear512 = requireFile("transparent/elysiumx2-icon-512x512.png");
const winIco = requireFile("ico/elysiumx2-black-bg.ico");
const winIcoClear = requireFile("ico/elysiumx2-transparent.ico");
const svgClear = requireFile("svg/elysiumx2-icon-transparent.svg");
const svgBlack = requireFile("svg/elysiumx2-icon-black-bg.svg");

mkdirSync(generated, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "elysium-icons-"));
try {
  const pngBySize = {};
  for (const size of [16, 32, 64, 128, 256, 512, 1024]) {
    const out = join(generated, `macos-${size}.png`);
    if (size === 1024) resizePng(black512, out, 1024);
    else if (existsSync(join(iconsRoot, `app-icons-black-bg/elysiumx2-app-icon-${size}x${size}.png`))) {
      copy(join(iconsRoot, `app-icons-black-bg/elysiumx2-app-icon-${size}x${size}.png`), out);
    } else {
      resizePng(black512, out, size);
    }
    pngBySize[size] = readFileSync(out);
  }
  const icnsPath = join(generated, "elysiumx2.icns");
  writeIcns(pngBySize, icnsPath);

  const desktopRes = join(root, "apps/desktop/resources");
  copy(winIco, join(desktopRes, "icon.ico"));
  copy(winIcoClear, join(desktopRes, "icon-transparent.ico"));
  copy(icnsPath, join(desktopRes, "icon.icns"));
  copy(join(generated, "macos-512.png"), join(desktopRes, "icon.png"));
  copy(svgClear, join(desktopRes, "icon.svg"));
  copy(svgBlack, join(desktopRes, "icon-black.svg"));
  copy(clear512, join(desktopRes, "icon-transparent.png"));

  const ui = join(root, "apps/desktop/src/renderer/icons");
  copy(svgClear, join(ui, "elysiumx2-icon-transparent.svg"));
  copy(svgBlack, join(ui, "elysiumx2-icon-black-bg.svg"));
  for (const size of [16, 32, 64, 128, 256, 512]) {
    copy(join(iconsRoot, `transparent/elysiumx2-icon-${size}x${size}.png`), join(ui, `elysiumx2-icon-${size}.png`));
    copy(
      join(iconsRoot, `app-icons-black-bg/elysiumx2-app-icon-${size}x${size}.png`),
      join(ui, `elysiumx2-app-icon-${size}.png`),
    );
  }

  const androidRes = join(root, "apps/android/app/src/main/res");
  const densities = [
    ["mipmap-mdpi", 48, 108],
    ["mipmap-hdpi", 72, 162],
    ["mipmap-xhdpi", 96, 216],
    ["mipmap-xxhdpi", 144, 324],
    ["mipmap-xxxhdpi", 192, 432],
  ];
  for (const [folder, launcher, adaptive] of densities) {
    const dir = join(androidRes, folder);
    resizePng(black512, join(dir, "ic_launcher.png"), launcher);
    resizePng(black512, join(dir, "ic_launcher_round.png"), launcher);
    padForeground(clear512, join(dir, "ic_launcher_foreground.png"), adaptive);
  }
  mkdirSync(join(androidRes, "mipmap-anydpi-v26"), { recursive: true });
  mkdirSync(join(androidRes, "drawable"), { recursive: true });
  mkdirSync(join(androidRes, "values"), { recursive: true });
  writeFileSync(
    join(androidRes, "drawable/ic_launcher_background.xml"),
    `<?xml version="1.0" encoding="utf-8"?>\n<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">\n    <solid android:color="#000000"/>\n</shape>\n`,
  );
  const adaptiveXml = `<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background"/>
    <foreground android:drawable="@mipmap/ic_launcher_foreground"/>
</adaptive-icon>
`;
  writeFileSync(join(androidRes, "mipmap-anydpi-v26/ic_launcher.xml"), adaptiveXml);
  writeFileSync(join(androidRes, "mipmap-anydpi-v26/ic_launcher_round.xml"), adaptiveXml);

  const androidAssets = join(root, "apps/android/app/src/main/assets/icons");
  copy(svgClear, join(androidAssets, "elysiumx2-icon-transparent.svg"));
  copy(clear512, join(androidAssets, "elysiumx2-icon-512.png"));
  copy(join(iconsRoot, "transparent/elysiumx2-icon-128x128.png"), join(androidAssets, "elysiumx2-icon-128.png"));

  writeFileSync(
    join(generated, "MANIFEST.json"),
    JSON.stringify(
      {
        windows: "apps/desktop/resources/icon.ico",
        windowsTransparent: "apps/desktop/resources/icon-transparent.ico",
        macos: "apps/desktop/resources/icon.icns",
        android: "apps/android/app/src/main/res/mipmap-*",
        ui: "apps/desktop/src/renderer/icons/",
      },
      null,
      2,
    ),
  );
  console.log("ElysiumX² icons generated for Windows, macOS, Android, and in-app UI.");
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
