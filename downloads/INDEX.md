# Layla MT Manager 2.26.10 — VIP (non-rooted)

- File: MT-2.26.10-LaylaClone-VIP.apk
- Package: layla.mt.plus (Layla MT Manager) — co-installable with the original MT
- VIP hooks embedded via LSPatch (no root needed): feature check forced ON, sign-in gate bypassed, auto-update suppressed
- Signed with the Layla recompile key (not the original CN=bin key)
- SHA-256 below (first 20 hex chars)

---

# Monopoly GO 1.82.0 — built-in stock + no-license injector (unrooted)

- File: MGO_1.82.0_stock_builtin_injector_nolicense.apk (329 MB, arm64-v8a + x86_64)
- Package: com.scopely.monopolygo 1.82.0 (vc 111024), minSdk 25 / targetSdk 36, "MONOPOLY GO"
- Single self-contained APK = 100% stock 1.82.0 game content (base/dex/global-metadata/AssetBundles byte-preserved, r7.bin = stock base) + in-process injector engine (libl7/m7/s7/u8t) + floating mod menu. No merge-then-repack corruption; stock Play split content intact.
- Injector is **built-in / unrooted**: install like a normal app, open, the menu floats over the game. No FPA/LSPatch, no root, no separate hub/overlay app needed.
- ACE (Ano Gamesafe) stays active: libanogs 100% stock, libanort 2-site patched so the re-signed cert boots; the engine fights ACE at runtime (proven MYS route).
- Signed CN="MGS Mod" (sha256 2cc3147d…), v1+v2+v3, zipalign -P 16. SHA-256 ba49d0a0…
- Direct: https://mohd012z.github.io/vibe/downloads/MGO_1.82.0_stock_builtin_injector_nolicense.apk

---

# Also in this folder
- Suno Pro — suno.ai web app cloned as a native Android app (design tokens, real plan table, Pro gates, create flow; offline demo engine, 6 synthesized tracks) → [SUNO-PRO.md](SUNO-PRO.md)
  - File: SunoPro-v1.apk (5.3 MB, com.aliph.suno, v2+v3 signed)
  - Direct: https://mohd012z.github.io/vibe/downloads/SunoPro-v1.apk

- Pulse Player 4.0.0 — YouTube / YT Music download (debug build) → [PULSEPLAYER.md](PULSEPLAYER.md)
  - File: PulsePlayer-4.0.0-yt-download.apk (46 MB), com.pulseplayer.app, CI build from PR #27
  - Direct: https://mohd012z.github.io/vibe/downloads/PulsePlayer-4.0.0-yt-download.apk

- Pulse Player 4.0.0 — YouTube download + no-ads (AI Pulse Studio base) → [PULSEPLAYER-ADFREE.md](PULSEPLAYER-ADFREE.md)
  - File: PulsePlayer-4.0.0-yt-download-adfree.apk (60 MB, arm64), in-player Download fixed, PR #28
  - Direct: https://mohd012z.github.io/vibe/downloads/PulsePlayer-4.0.0-yt-download-adfree.apk

- R2AI for Android — on-device radare2 6.2.4 + LLM decompiler (Minda built-in / ChatGPT via your OpenAI key / offline Raw pdc) → [R2AI-ANDROID.md](R2AI-ANDROID.md)
  - File: r2ai-android-v2.0.1-aarch64.apk (70 MB, arm64, com.r2ai.app) — v2.0.1: MINDA KEY FIX (401) + EXPIRY AUTO-DETECT
  - Direct: https://mohd012z.github.io/vibe/downloads/r2ai-android-v2.0.1-aarch64.apk
  - (v1.1–v1.9 superseded)

## Suno DL — our own Suno downloader (token-reuse)
- File: [SunoDL-v1.apk](SunoDL-v1.apk) (54 KB) — paste browser Cookie -> verify -> lookup song url / library / create -> MP3+cover download + history
- Package com.aliph.sunodl · v2+v3 · [info](SUNO-DL.md)
