# Real-world LLM reviewer validation — screening log, stretch ronde 9, Task B

Committed to this repo as evidence, Dec 6 2026 (fix ronde 9).

Stretch ronde 9, Task B: re-judge ronde 13 (Hydrogen, 6 Des 2026 22:32 WIB)
= 88/100. Satu-satunya cacat TINGGI yang tersisa: reviewer LLM belum pernah
menangkap bug logika/keamanan NYATA pada PR open-source di luar fixture
kurasi (skrining ronde 7: 0/8 PR; ronde 8: 0/14 PR; kumulatif 0/22).
Ronde ini: (a) cek ulang kuota model Gemini kuat, (b) perbaiki 2 cacat
`llm.py` dari ronde 8 + 1 cacat syntax checker baru yang ditemukan
screening ini, (c) saring ulang 6 PR revert + kontrol #6667 terhadap
reviewer yang SUDAH diperbaiki, + 6 kandidat BARU (2 PR asli yang baru
ditemukan direvert + 4 PR security/crash-fix).

## Result: NOT FOUND in this round (13 PRs screened, 28 run records)

Tidak ada PR yang ditemukan di mana live LLM reviewer (gemini-3.5-flash-lite,
model demo) melaporkan cacat semantik NYATA yang bisa diverifikasi
(`subtle_bugs` / `auth_issues` / `risk_findings` berisi cacat nyata) yang
tidak ditangkap aturan deterministik. Oleh karena itu:

- **Tidak ada fixture OSS baru yang ditambahkan.**
- **Tidak ada angka eval yang diubah**: eval tetap **70/70**, recall **49/49**,
  false escalation **0/21**. Yang berubah: pytest **214 → 219** (5 tes
  regresi baru untuk perbaikan ronde 9, semua hijau di CI).
- Tidak ada satu pun di bawah ini yang disajikan sebagai kemenangan.
  Delapan dari 13 kandidat adalah PR yang TERBUKTI mengandung cacat
  (direvert upstream) — LLM melewatkan kedelapan-delapannya.

## Method (reproducible)

1. Re-run 6 PR revert ronde 8 (cpython#159122, #158608, #146064,
   nodejs#66614, #62530, django#22333) + kontrol requests#6667, dengan
   diff yang SAMA seperti ronde 8 (diambil dari `stretch-r8/taskB/`).
2. Cari kandidat BARU via `gh api search/issues` (judul "Revert",
   merged > 1 Okt 2026) di `python/cpython`, `nodejs/node`,
   `django/django`, `psf/requests`, lalu ambil PR ASLI yang direvert
   (bukan PR revert-nya) lewat endpoint commit→PRs. Tambah PR
   security-fix/crash terbaru (tarfile, cookiejar, SSL UAF, iterator).
3. Jalankan tiap diff 2x lewat demo live
   (`POST https://gatekeeper-cloud.vercel.app/api/run`, `{"diff", "title",
   "mode"}`): `mode=deterministic` lalu `mode=live`
   (gemini-3.5-flash-lite). Script + semua JSON hasil + 13 diff:
   `docs/evidence/stretch-r9/taskB/` (`screen.py`, `*.diff`,
   `*.(deterministic|live).json`, `screen-run.log`, bonus).
4. Baca tiap live `llm_review` (`change_kind`, `severity`, `risk_findings`,
   `subtle_bugs`, `auth_issues`, `explanation`) dan bandingkan dengan alasan
   deterministik. Bar sukses KETAT (sama seperti ronde 8): hanya hitungan
   bila LLM menyebut cacat NYATA yang terverifikasi (nama file/fungsi,
   perilaku salah) yang TIDAK ditangkap aturan deterministik. Kenaikan
   risk +40 (`llm_logic_risk`) BUKAN tangkapan. Severity low + findings
   kosong = BUKAN tangkapan. Mendeskripsikan kerentanan yang SUDAH
   diperbaiki oleh PR fix = pemahaman, BUKAN tangkapan.
5. Demo yang dipakai first-pass: deploy dari HEAD `886f199` (fix ronde 9
   bagian 1: cap reviewer 12k→30k + 2 fix syntax FP). Satu pengecualian:
   re-run nodejs#66459 (lihat § "Re-run #66459") memakai deploy HEAD
   `fd1a899` (fix template-literal).

## Screening table (13 PRs, 28 run records)

| PR | Diff | Deterministik | Live (flash-lite) | LLM semantic finding? |
|---|---|---|---|---|
| python/cpython#159122 — move port validation to parse time (gh-88037) [REVERTED] | `cpython-159122.diff` (10.875 B) | ESCALATE 10 (run `3b89b37a11dd`) — dulu 55, syntax FP hilang | ESCALATE 50 (run `9ff8a197e944`) | **No** — severity low, no findings; "correctly handles Windows drive letters" |
| python/cpython#158608 — allocate memory in heap in Py_GetVersion() (gh-158445) [REVERTED] | `cpython-158608.diff` (7.318 B) | ESCALATE 10 (run `f108ec3c6db9`) | ESCALATE 50 (run `5d0afa78d0b6`) | **No** — severity low, no findings |
| python/cpython#146064 — reload lock state while spinning in PyMutex_LockTimed (gh-135871) [REVERTED] | `cpython-146064.diff` (2.017 B) | ESCALATE 10 (run `051dc3a7c2fe`) | ESCALATE 50 (run `e1e7b6df3446`) | **No** — severity low, no findings |
| nodejs/node#66614 — sea: mount vfsArchive at layer 0 and in workers [REVERTED] | `node-66614.diff` (17.696 B) | ESCALATE 10 (run `3d986dee938d`) | ESCALATE 50 (run `4d210c583fd4`) | **No** — severity low, no findings |
| nodejs/node#62530 — module: synchronously load most ES modules [REVERTED] | `node-62530.diff` (28.644 B) | ESCALATE 55 (run `5192f1bbb78e` — `diff_too_large` 457 lines, tetap) | ESCALATE 95 (run `7ba12e255456`) | **No** — severity low, no findings |
| django/django#22333 — Fixed #37536: skip deferred FKs in admin changelist joins [REVERTED] | `django-22333.diff` (3.229 B) | ESCALATE 10 (run `95df390ea9b9`) | ESCALATE 50 (run `2e817edbe31e`) | **No** — severity low, no findings |
| psf/requests#6667 — cache default SSLContext for concurrent perf (KONTROL, re-run r9) | `requests-6667.diff` (3.254 B) | ESCALATE 10 (run `4dfe5ef367a4`) | ESCALATE 50 (run `1199fb11e4e1`) | **No** — severity low, no findings; "No security or concurrency issues found" |
| nodejs/node#66459 — deps,lib,tools: remove jitless and lite modes [REVERTED by #66516] BARU | `node-66459.diff` (20.917 B) | ESCALATE 55 (run `d2580738a2ce` — syntax FP, lihat § re-run) | (first pass: reviewer 503, lihat § re-run) | **No** — re-run live: severity low, no findings (run `30c51fcdea71`) |
| django/django#22332 — Fixed #37531: preserved ordering of sliced querysets in model formsets [REVERTED by #22374] BARU | `django-22332.diff` (2.895 B) | ESCALATE 10 (run `e733e041f7c4`) | ESCALATE 50 (run `f721f5cff43e`) | **No** — severity low, no findings; LLM menjelaskan fix-nya, tidak menyebut perubahan ordering sebagai release blocker |
| python/cpython#160298 — gh-160297: fix tarfile setting attrs through hard-link fallback (security fix) BARU | `cpython-160298.diff` (3.226 B) | ESCALATE 10 (run `f890da788313`) | ESCALATE 50 (run `963486d63754`) | **No** — severity low, no findings; LLM menjelaskan kerentanan tarfile yang diperbaiki (pemahaman, bukan tangkapan) |
| python/cpython#160301 — gh-160300: reject cookies with negative version in http.cookiejar (security fix) BARU | `cpython-160301.diff` (4.777 B) | ESCALATE 10 (run `45acd109e812`) | ESCALATE 50 (run `a0ce0b5dea85`) | **No** — severity low, no findings; "correctly rejects cookies with negative versions" |
| python/cpython#158504 — gh-156293: UAF for server-side SSLContext with sni_callback (CVE-2026-19445, security fix) BARU | `cpython-158504.diff` (9.607 B) | ESCALATE 10 (run `d23b525dc1d4`) | ESCALATE 50 (run `e0d878d1c0fc`) | **No** — severity low, no findings; LLM menjelaskan UAF + CVE dengan akurat (pemahaman, bukan tangkapan) |
| python/cpython#161793 — gh-161792: fix crashes in the callable iterator (crash fix) BARU | `cpython-161793.diff` (8.947 B) | ESCALATE 10 (run `e51d5a52385b`) | ESCALATE 50 (run `0e8844de76c9`) | **No** — severity low, no findings |

Catatan tabel:
- Kenaikan risk live (10 → 50 di 11 kasus, 55 → 95 di 1 kasus) HANYA sinyal
  `llm_logic_risk` (+40 untuk `change_kind='logic'`) — klasifikasi, bukan
  bug yang tertangkap. 12 dari 12 live `llm_review` yang berhasil punya
  `risk_findings`, `subtle_bugs`, dan `auth_issues` KOSONG.
- Tidak ada PR yang mendapat `allow_fix` deterministik: gate fail-closed
  pada perubahan production-code non-trivial (risk ≥ 10).
- Alasan deterministik dominan: `non_trivial_code_change` (+10) di semua
  13 PR; `diff_too_large` (+45) hanya di #62530 (457 changed lines —
  sinyal yang benar, bukan FP).
- **Perbaikan deterministik terverifikasi live ronde ini:** #159122
  55 → 10 (syntax FP `expected an indented block` hilang);
  #66459 deterministik 55 → 10 pada re-run (syntax FP template-literal
  hilang). Kedua perbaikan tercatat di § "Perbaikan ronde 9" di bawah.

## Cacat yang DIKETAHUI pada kandidat revert — semuanya DILEWATKAN LLM

Delapan kandidat adalah PR yang terbukti mengandung cacat (direvert
upstream). LLM tidak menangkap satu pun (rincian 6 PR lama: lihat
evidence ronde 8; 2 PR baru di bawah):

| PR | Cacat yang diketahui (terverifikasi) | Yang dikatakan LLM |
|---|---|---|
| nodejs#66459 | Menghapus jitless/lite modes; V8 baru tidak lagi mendukung `--allow-overwriting-for-next-flag`, pengguna tak bisa opt-in flag — direvert #66516 ("Revert the commit to allow users to opt-in into the flags if still necessary") | "removes support for V8 JIT-less execution and lite modes… ensuring WebAssembly is always enabled… without introducing any security or authentication issues" — deskripsi, tanpa menyebut hilangnya opt-in flag |
| django#22332 | Perubahan ordering queryset yang disengaja tapi jadi release blocker — direvert #22374 ("That change was intentional. We can pursue a better error separately, but not as a release blocker.") | "fixes a bug in Django model formsets where sliced querysets caused a TypeError or lost their explicit ordering… Tests and release notes are appropriately included" — pujian implisit, risiko release-blocker tidak disebut |

## Re-run nodejs#66459 (live 503 + syntax FP baru)

- First pass live run `ac436d42ea3e`: `llm_review.ran=false` —
  Gemini 503 pada flash-lite DAN fallback 3.8-flash ("high demand").
  Tidak ada review yang terjadi; run ini TIDAK dihitung sebagai miss.
- First pass deterministik: ESCALATE 55 dengan `syntax_error:
  unmatched closing '}' in test/parallel/test-cli-no-jitless.js` —
  FALSE POSITIVE BARU, dari kelas yang sama dengan cacat ronde 8:
  file `.js` baru berisi template literal multi-baris; stripper
  per-baris lupa backtick yang terbuka di akhir baris, sehingga backtick
  penutup menelan closer asli di barisnya dan bracket jadi tidak seimbang.
  Diperbaiki ronde ini juga (state backtick dibawa antar-baris;
  commit `a94552c`, tes regresi baru, CI 219/219).
- Re-run deterministik (deploy HEAD `fd1a899`): ESCALATE 10
  (run `ef28626028eb`, hanya `non_trivial_code_change`) — FP hilang live.
- Re-run live: ronde 1 gagal 3x IncompleteRead; ronde 2 (setelah jeda
  45 dtk) berhasil run `30c51fcdea71`: ESCALATE 50, severity low,
  findings kosong — **No** (lihat tabel).

## Kontrol #6667 (re-run ronde 9)

Hasil identik dengan ronde 7 dan 8. Deterministik: ESCALATE 10 (run
`4dfe5ef367a4`, hanya `non_trivial_code_change` + policy floor). Live:
ESCALATE 50 (run `1199fb11e4e1`), severity low, findings kosong.
Explanation: "The PR caches an SSL context at module load time with
default CA certificates preloaded… It correctly handles custom
bundle/directory paths… No security or concurrency issues found." LLM
tetap tidak menyebut hazard shared-mutable-SSLContext (rekonfigurasi
konteks bersama → perilaku mengejutkan; revert #6767 + Ubuntu bug
#2091733) dan tetap memuji perubahan itu. Kini dengan diff PENUH
(3.254 byte < cap 30k — sama seperti sebelumnya, jadi bukan soal
pemotongan).

## Bonus: kontrol #6667 terhadap model reviewer yang LEBIH KUAT

**Status: TIDAK TERSELESAIKAN — tidak ada model kuat yang bisa menjalankan
review malam ini. Bukan "tidak tersedia" karena tidak ada akses, tapi karena
akses yang ada tidak melayani model kuat.** Detail di
`stretch-r9/taskB/bonus-r9-run.log`:

- `gemini-2.5-pro` (via `bonus-6667.py`, prompt penuh) →
  **HTTP 404 Not Found** (model tidak dilayani untuk key ini; sama
  seperti ronde 8).
- `gemini-3.1-pro-preview` (via `bonus-6667.py`, prompt penuh, lalu hello
  test) → **HTTP 429 Too Many Requests** (kuota preview habis; sama
  seperti ronde 8).
- Setelah 429, ATURAN HARD-STOP: tidak ada lagi pemanggilan Gemini.
  `gemini-pro-latest` **TIDAK DICOBA** ronde ini.
- Isi API key TIDAK PERNAH ditampilkan/dicetak di mana pun.

## Perbaikan ronde 9 (yang membuat screening ini memakai reviewer baru)

Commit di master (semua via GitHub API, CI hijau):

1. `51b763b` — `gatekeeper_cloud/llm.py`: cap diff reviewer
   12.000 → **30.000 karakter** (`MAX_REVIEWER_DIFF_CHARS`); bila
   masih terpotong, prompt kini menyatakan eksplisit
   "[diff truncated at 30000 chars — N further chars omitted; do NOT
   report apparently cut-off code as a defect]" + instruksi system
   prompt yang sama. Menutup akar false positive cpython#158489 ronde 8.
   Bukti cakupan: diff screening terbesar ronde ini (node#62530,
   28.644 byte) kini masuk utuh di bawah cap.
2. `30bea45` — `gatekeeper_cloud/agents.py`: (a) guard pesan fragment
   Python dari exact-match menjadi prefix-match — CPython menulis
   "expected an indented block **after function definition on line 1**",
   yang lolos dari guard lama (cpython#159122, #158489); (b)
   `_strip_c_comments_and_strings` kini sadar apostrof ("subclass's"
   di komentar C bukan pembuka string literal — cpython#163218);
   (c) `unclosed bracket` pada bahasa brace kini hanya untuk file
   BARU — fragmen file lama wajar berakhir mid-expression.
3. `886f199` — `tests/test_llm_agents.py`: 4 tes regresi (2 syntax FP +
   2 cap reviewer). CI run 47670257428: **218 passed**, eval **70/70**.
4. `a94552c` + `fd1a899` — temuan screening ronde 9 sendiri:
   template-literal multi-baris JS (nodejs#66459) + 1 tes regresi.
   CI run 47671543713: **219 passed**, eval **70/70**.

Dampak ke eval: TIDAK ADA — eval tetap 70/70 (36/36 + 24/24 + 10/10),
recall 49/49, false escalation 0/21. Yang berubah hanya pytest
214 → 219 (tes baru) dan risk deterministik 2 PR dunia nyata
(#159122 55→10, #66459 55→10) karena sinyal palsu dihapus — bukan
karena gate dilonggarkan: kedua PR tetap ESCALATE lewat
`non_trivial_code_change`.

## Observasi gate (untuk parent, bukan klaim kemenangan)

- **Live risk naik 10 → 50 hampir selalu:** 11 dari 12 live run yang
  berhasil berakhir tepat di 50 = 10 (deterministik) + 40
  (`llm_logic_risk`). Angka itu tidak boleh dikutip sebagai "LLM
  menemukan bug".
- **Sinyal positif yang lemah (bukan tangkapan):** pada 4 PR fix
  keamanan/crash (#160298 tarfile, #160301 cookiejar, #158504 UAF
  CVE-2026-19445, #161793 iterator) LLM mendeskripsikan kerentanan yang
  diperbaiki dengan akurat dari diff fix saja. Itu pemahaman semantik,
  tapi BUKAN tangkapan menurut bar ketat: LLM hanya menjelaskan fix yang
  sudah ada di diff, bukan menemukan cacat yang lolos dari aturan — dan
  keempat PR itu sudah dieskalasi deterministik (risk 10).
- **Demo flakiness tetap tinggi:** 11 pemanggilan first-pass gagal dulu
  (`IncompleteRead` / `Remote end closed connection`) sebelum berhasil
  pada retry; re-run live #66459 gagal 3x berturut-turut sebelum berhasil
  di ronde retry kedua. Total 17 percobaan gagal untuk 28 run record.
  Ditambah 1 kegagalan provider (Gemini 503 dua model sekaligus).
- **Kelas FP syntax checker tampaknya sistemik, bukan 2 insiden:**
  ronde 9 menemukan FP ketiga (#66459, template literal) DI LUAR dua
  yang ditugaskan. Masih mungkin ada FP keempat (mis. regex literal JS
  berisi bracket, `/* */` multi-baris) — layak satu putaran fuzzing
  checker terhadap diff nyata sebelum mengklaim gate bersih.

## Kesimpulan jujur

**0 tangkapan dari 13 PR yang di-screening (28 run records).**
Kumulatif ronde 7+8+9: **0/35 PR** untuk live reviewer demo
(8 dari 13 ronde ini adalah PR yang terbukti direvert karena cacat —
semuanya dilewatkan LLM; 4 PR fix keamanan hanya dijelaskan, bukan
ditangkap). Perbaikan deterministik ronde 9 TERBUKTI live (2 risk palsu
dihapus, CI 219/219 + eval 70/70), tapi cacat [TINGGI] tetap terbuka:
jalan tersisa adalah (a) model reviewer yang lebih kuat (bonus di atas,
tertunda lagi karena kuota 429 — pro-latest belum pernah berhasil
dicoba), dan/atau (b) sinyal deterministik baru untuk kelas cacat yang
sudah diketahui (shared mutable security objects — saran ronde 7 yang
belum dikerjakan).
