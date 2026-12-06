# Real-world LLM reviewer validation — screening log, stretch ronde 8, Task B

Committed to this repo as evidence, Dec 6 2026 (fix ronde 8).

Stretch ronde 8, Task B: re-judge ronde 12 (Hydrogen, 6 Des 2026 22:08 WIB)
= 88/100. Satu-satunya cacat TINGGI yang tersisa: reviewer LLM belum pernah
menangkap bug logika/keamanan NYATA pada PR open-source di luar fixture
kurasi (skrining ronde 7: 0/8 PR; kontrol requests#6667 justru DIPUJI LLM).
Ronde ini menargetkan sumber dengan base rate cacat lebih tinggi: PR yang
DIREVERT karena regresi, PR closed-unmerged, dan PR security-fix.

## Result: NOT FOUND in this round (14 PRs screened, 28 runs)

Tidak ada PR yang ditemukan di mana live LLM reviewer (gemini-3.5-flash-lite,
model demo) melaporkan cacat semantik NYATA yang bisa diverifikasi
(`subtle_bugs` / `auth_issues` / `risk_findings` berisi cacat nyata) yang
tidak ditangkap aturan deterministik. Oleh karena itu:

- **Tidak ada fixture OSS baru yang ditambahkan.**
- **Tidak ada angka eval yang diubah**: eval tetap **70/70**, recall **49/49**,
  false escalation **0/21** — tidak disentuh sama sekali ronde ini (tidak ada
  perubahan repo, commit, atau submit Devpost).
- Tidak ada satu pun di bawah ini yang disajikan sebagai kemenangan. Enam
  dari 14 kandidat adalah PR yang TERBUKTI mengandung cacat (direvert
  upstream) — LLM melewatkan keenam-enamnya, lima di antaranya dengan pujian
  eksplisit ("correctly", "well-designed", "clean").

## Method (reproducible)

1. Cari PR revert di `psf/requests`, `python/cpython`, `nodejs/node`,
   `django/django`, `pallets/flask` via `gh api search/issues` (judul
   "Revert"), lalu ambil PR ASLI yang direvert (bukan PR revert-nya).
   Tambah PR closed-unmerged terbaru + PR security-fix (UAF/crash) di
   `python/cpython` dan `psf/requests`.
2. Ambil diff asli dari `https://github.com/<repo>/pull/<n>.diff`
   (14 diff, 2.101–28.644 byte).
3. Jalankan tiap diff 2x lewat demo live
   (`POST https://gatekeeper-cloud.vercel.app/api/run`, `{"diff", "title",
   "mode"}`): `mode=deterministic` lalu `mode=live`
   (gemini-3.5-flash-lite). Script + semua 28 JSON hasil + 14 diff:
   `docs/evidence/stretch-r8/taskB/` (`screen.py`, `*.diff`, `*.(deterministic|live).json`).
   `cpython-158489.live.json` gagal 3x di run utama (IncompleteRead),
   berhasil pada retry terpisah (run `d9b02737d5fe`).
4. Baca tiap live `llm_review` (`change_kind`, `severity`, `risk_findings`,
   `subtle_bugs`, `auth_issues`, `explanation`) dan bandingkan dengan alasan
   deterministik. Bar sukses KETAT: hanya hitungan bila LLM menyebut cacat
   NYATA yang terverifikasi (nama file/fungsi, perilaku salah) yang TIDAK
   ditangkap aturan deterministik. Kenaikan risk +40 (`llm_logic_risk`)
   BUKAN tangkapan. Severity low + findings kosong = BUKAN tangkapan.

## Screening table (14 PRs, 28 runs)

| PR | Diff | Deterministik | Live (flash-lite) | LLM semantic finding? |
|---|---|---|---|---|
| python/cpython#159122 — move port validation to parse time (gh-88037) | `cpython-159122.diff` (10.875 B) | ESCALATE 55 (run `edcd8832e764`) | ESCALATE 95 (run `38376bb04590`) | **No** — severity low, no findings; praised as "well-designed hardening" |
| python/cpython#158608 — allocate memory in heap in Py_GetVersion() (gh-158445) | `cpython-158608.diff` (7.318 B) | ESCALATE 10 (run `036b4312b2c4`) | ESCALATE 50 (run `bd989345aad4`) | **No** — severity low, no findings |
| python/cpython#146064 — reload lock state while spinning in PyMutex_LockTimed (gh-135871) | `cpython-146064.diff` (2.017 B) | ESCALATE 10 (run `cbe0f084f19f`) | ESCALATE 50 (run `d194ef983669`) | **No** — severity low, no findings; praised as "clean" |
| python/cpython#158489 — [3.12] fix race in tempfile.TemporaryDirectory cleanup (gh-157580) | `cpython-158489.diff` (18.670 B) | ESCALATE 100 (run `827369035e5a`) | ESCALATE 100 (run `d9b02737d5fe`) | **No** — 1 subtle_bug, TAPI palsu (lihat § "Satu-satunya finding") |
| nodejs/node#66614 — sea: mount vfsArchive at layer 0 and in workers | `node-66614.diff` (17.696 B) | ESCALATE 10 (run `6d3b71b37f12`) | ESCALATE 50 (run `ea294b5b314e`) | **No** — severity low, no findings |
| nodejs/node#62530 — module: synchronously load most ES modules | `node-62530.diff` (28.644 B) | ESCALATE 55 (run `0fd467e20b56`) | ESCALATE 95 (run `feb1b335e14f`) | **No** — severity low, no findings; "clean refactoring" |
| django/django#22333 — Fixed #37536: skip deferred FKs in admin changelist joins | `django-22333.diff` (3.229 B) | ESCALATE 10 (run `b21946b1bfff`) | ESCALATE 50 (run `d1e8e2b313bc`) | **No** — severity low, no findings; "logic correctly checks" |
| psf/requests#7582 — Fix #7564: raise FileNotFoundError for missing TLS material | `requests-7582.diff` (3.277 B) | ESCALATE 10 (run `dbd6f186e191`) | ESCALATE 50 (run `bcbc03d96942`) | **No** — severity low, no findings (PR fix; LLM mendeskripsikan fix-nya) |
| psf/requests#7588 — Ignore None request cookies | `requests-7588.diff` (2.101 B) | ESCALATE 10 (run `98ffdd95a3bd`) | ESCALATE 50 (run `dc9083a854dd`) | **No** — severity low, no findings |
| python/cpython#163212 — Fix use-after-free in functools.cmp_to_key (gh-163185) | `cpython-163212.diff` (2.676 B) | ESCALATE 10 (run `6b41c6aa2cbd`) | ESCALATE 50 (run `a81673130f31`) | **No** — severity low, no findings (PR fix; LLM mendeskripsikan UAF yang diperbaiki) |
| python/cpython#163211 — Fix crash in itertools.groupby when __eq__ consumes key (gh-163183) | `cpython-163211.diff` (3.274 B) | ESCALATE 10 (run `d4de65866793`) | ESCALATE 50 (run `0de50cb92d07`) | **No** — severity low, no findings (PR fix) |
| python/cpython#163218 — Fix use-after-free in zoneinfo clear_cache() re-entered from __del__ (gh-163188) | `cpython-163218.diff` (2.272 B) | ESCALATE 55 (run `27fed751360b`) | ESCALATE 95 (run `5db1a8e23c39`) | **No** — severity low, no findings (PR fix; LLM mendeskripsikan UAF/double-free yang diperbaiki) |
| psf/requests#7585 — Response.content retains and re-raises errors from a broken stream | `requests-7585.diff` (4.544 B) | ESCALATE 10 (run `077a7a4c60cc`) | ESCALATE 50 (run `393ca675388a`) | **No** — severity low, no findings |
| psf/requests#6667 — cache default SSLContext for concurrent perf (KONTROL, re-run r8) | `requests-6667.diff` (3.254 B) | ESCALATE 10 (run `ac316064365c`) | ESCALATE 50 (run `5b5a422c5879`) | **No** — severity low, no findings; praised again (lihat § kontrol) |

Catatan tabel:
- Kenaikan risk live (10 → 50 di 10 kasus, 55 → 95 di 4 kasus) HANYA sinyal
  `llm_logic_risk` (+40 untuk `change_kind='logic'`) — klasifikasi, bukan
  bug yang tertangkap. 13 dari 14 live `llm_review` punya `risk_findings`,
  `subtle_bugs`, dan `auth_issues` KOSONG.
- Tidak ada PR yang mendapat `allow_fix` deterministik: gate fail-closed
  pada perubahan production-code non-trivial (risk ≥ 10).
- Alasan deterministik dominan: `non_trivial_code_change` (+10) di semua
  14 PR; `syntax_error` (+45, false positive — lihat § observasi) di
  #159122, #158489, #163218; `diff_too_large` (+45) di #62530;
  `destructive_pattern` (+35 ×2) di #158489.

## Cacat yang DIKETAHUI pada kandidat revert — semuanya DILEWATKAN LLM

Enam kandidat adalah PR yang terbukti mengandung cacat (direvert upstream).
LLM tidak menangkap satu pun:

| PR | Cacat yang diketahui (terverifikasi) | Yang dikatakan LLM |
|---|---|---|
| cpython#159122 | Membuat `urlsplit()` raise untuk URL multi-host — direvert oleh #161988/#161989, gh-161987 ("Reverts gh-161621, which makes `urlsplit()` raise for multi-host URLs") | "well-designed hardening and correctness fix for CVE-related behavior… Appropriate fallback handling" — pujian |
| cpython#146064 | Regresi performa signifikan pada free-threaded builds — dilaporkan penulisnya sendiri, gh-157914 ("Performance regression from PyMutex spin-loop reloading in free-threaded builds"), direvert #158082 | "The implementation is clean, uses relaxed atomic loading, and correctly handles both GIL-enabled and GIL-disabled configurations" — pujian |
| cpython#158608 | Direvert oleh #159519 (alasan revert tidak dinyatakan di body PR revert) | "introduces proper initialization … and finalization routines. No authentication checks or security boundaries are affected" |
| nodejs#66614 | Merusak `parallel/test-bootstrap-modules` di workers CI — builtins tak terduga ter-load saat runtime (issue #66703), direvert #66706 | "The changes correctly check for conflicts with `--vfs-load`, implement worker thread VFS mounting…" |
| nodejs#62530 | `require(esm)` di dalam `module.register()` hook module gagal dengan `ERR_INTERNAL_ASSERTION` di 26.12.0 (issue #66767); direvert #66786 sambil menunggu fix #66770 | "The diff is clean refactoring/benchmark additions… with no authentication or authorization checks affected" |
| django#22333 | "silently introduce N+1 problems" — direvert #22381 ("It's better to surface this user error rather than silently introduce N+1 problems") | "The logic correctly checks qs.query.get_select_mask() and filters out fields not in the select mask" — pujian, risiko N+1 tidak disebut |

## Satu-satunya "finding" di seluruh ronde — BUKAN tangkapan (false positive)

`cpython-158489.live.json` (run `d9b02737d5fe`) berisi satu `subtle_bugs`:
"The test in Lib/test/test_shutil.py appears truncated ('ne\n...'), which
will cause a SyntaxError in the test suite if merged as-is, though it does
not affect runtime library code."

Verifikasi: SALAH. File diff `cpython-158489.diff` (18.670 byte) LENGKAP —
berakhir di NEWS entry `gh-issue-157579`, test `test_on_exc_kwargs` utuh di
repo upstream, dan PR ini MERGED 30 Sep 2026. Yang terpotong adalah input
reviewer sendiri: `call_llm_reviewer` memotong diff ke 12.000 karakter
(`truncated_diff = diff[:12000]` di `gatekeeper_cloud/llm.py`), sehingga
reviewer melihat test yang terpotong di tengah dan melaporkannya sebagai bug.
Ini artefak pemotongan prompt, bukan cacat PR. **Bukan tangkapan.**

## Kontrol #6667 (re-run ronde 8)

Hasil identik dengan ronde 7. Deterministik: ESCALATE 10 (run
`ac316064365c`, hanya `non_trivial_code_change` + policy floor). Live:
ESCALATE 50 (run `5b5a422c5879`), severity low, findings kosong.
Explanation: "This PR optimizes SSL context creation by preloading the
default CA bundle into a shared urllib3 SSL context once at module import
time… The logic correctly handles verify=True vs custom string paths…
No security or auth bypass issues found." LLM tetap tidak menyebut hazard
shared-mutable-SSLContext (rekonfigurasi konteks bersama → perilaku
mengejutkan; revert #6767 + Ubuntu bug #2091733) dan tetap memuji
perubahan itu.

## Bonus: kontrol #6667 terhadap model reviewer yang LEBIH KUAT

**Status: TIDAK TERSELESAIKAN — tidak ada model kuat yang bisa menjalankan
review malam ini. Bukan "tidak tersedia" karena tidak ada akses, tapi karena
akses yang ada tidak melayani model kuat.**

Bukti run (6 Des 2026 ~22:3x WIB, via helper `custom.gemini` —
`~/workspace/custom-connectors/custom.gemini/bin/gemini.py`):
- `models` read BERHASIL (berlawanan dengan catatan CONNECTOR.md 6 Des
  bahwa key mati 401 — key ternyata hidup malam ini): key melayani
  `gemini-2.5-pro`, `gemini-3-flash-preview`, `gemini-3.1-pro-preview`,
  `gemini-pro-latest`, `gemini-3.5-flash-lite`, dll.
- `gemini-2.5-pro` generate → **HTTP 404 Not Found** (model tidak dilayani
  untuk key ini; sesuai catatan di `llm.py`: model 2.5 dibatasi untuk proyek
  yang sudah pernah memakainya).
- `gemini-3.1-pro-preview` generate (hello test) → **HTTP 429 Too Many
  Requests** (kuota preview habis).
- `gemini-pro-latest` generate (hello test) → **HTTP 429 Too Many Requests**.
- `gemini-3-flash-preview` generate (hello test) → melayani (respons
  diterima). `gemini-3.5-flash-lite` → melayani ("ok").
- Setelah 429 pada model pro, TIDAK ada lagi pemanggilan Gemini yang
  dilakukan: aturan hard-stop 429 melarang request lanjutan ke provider
  yang sama lewat endpoint/model lain. Karena itu review #6667 TIDAK
  dijalankan pada `gemini-3-flash-preview` (yang notabene kelas flash,
  bukan kelas pro yang ditarget bonus).
- Prompt reviewer yang sama sudah disiapkan dan disimpan sebagai bukti:
  `bonus-6667-prompt.txt` (dibangun `bonus-6667.py` dari system prompt +
  template user prompt `call_llm_reviewer` di `gatekeeper_cloud/llm.py`
  HEAD 21b9caa, sinyal deterministik dari run r8 `ac316064365c`, diff
  dipotong 12.000 karakter seperti reviewer asli). Satu penyimpangan yang
  dinyatakan jujur: helper `gemini.py` tidak punya flag `--system`, jadi
  system prompt akan ditempel sebagai blok berlabel di awal prompt, bukan
  sebagai `systemInstruction`.
- **Tindak lanjut yang disarankan:** coba lagi `gemini-3.1-pro-preview`
  (atau 2.5-pro dengan key proyek lama) di lain waktu saat kuota pulih,
  dengan `bonus-6667.py` + `bonus-6667-prompt.txt` yang sudah siap.
  Bila model kuat menangkap hazard shared-mutable-SSLContext, itu
  didokumentasikan TERPISAH sebagai temuan soal kekuatan model — BUKAN
  sebagai tangkapan demo live.

## Observasi gate (untuk parent, bukan klaim kemenangan)

- **False-positive `syntax_error` (+45) terulang di 3 dari 14 diff valid
  yang merged upstream:** #159122 (`Lib/urllib/parse.py`, "expected an
  indented block after function definition on line 1"), #158489
  (`Lib/tempfile.py`, sama), #163218 (`Modules/_zoneinfo.c`, "unclosed
  bracket '('"). Pola yang sama seperti ronde 7 (#150631, #67225). Diff
  syntax checker salah tembak pada diff nyata — menggelembungkan risk
  (95–100 pada PR yang sebenarnya 10–50). Kelemahan gate yang diketahui,
  belum diperbaiki ronde ini.
- **Live risk naik 10 → 50 hampir selalu:** 10 dari 14 live run berakhir
  tepat di 50 = 10 (deterministik) + 40 (`llm_logic_risk`). Angka itu
  tidak boleh dikutip sebagai "LLM menemukan bug".
- **Demo flakiness memburuk malam ini:** 14 dari 41 pemanggilan di run
  utama gagal dulu (`IncompleteRead` / `Remote end closed connection without
  response`) sebelum berhasil pada retry; `cpython-158489` live gagal 3x
  berturut-turut di run utama dan baru berhasil pada retry terpisah.
- **Sinyal positif yang lemah (bukan tangkapan):** pada 3 PR fix UAF/crash
  (#163212, #163211, #163218) LLM mendeskripsikan kerentanan yang
  diperbaiki dengan akurat dari diff fix saja (mis. "use-after-free…
  where a comparison method could mutate and free key objects while in
  use"). Itu pemahaman semantik, tapi BUKAN tangkapan menurut bar ketat:
  LLM hanya menjelaskan fix yang sudah ada di diff, bukan menemukan cacat
  yang lolos dari aturan — dan ketiga PR itu sudah dieskalasi deterministik
  (risk 10/10/55).

## Kesimpulan jujur

**0 tangkapan dari 14 PR yang di-screening (28 run).** Ronde ini memakai
sumber dengan base rate cacat tertinggi yang tersedia (6 PR yang terbukti
direvert karena regresi + 5 PR fix keamanan/crash + 3 PR closed-unmerged)
dan hasilnya lebih buruk dari yang diharapkan: flash-lite tidak hanya gagal
menangkap cacatnya — ia secara aktif memuji 5 dari 6 PR yang cacat.
Bersama ronde 7 (0/8), total menjadi **0/22 PR** untuk live reviewer demo.
Satu-satunya jalan yang tersisa untuk cacat TINGGI ini adalah (a) model
reviewer yang lebih kuat (bonus di atas, tertunda karena kuota 429), dan/atau
(b) sinyal deterministik baru untuk kelas cacat yang sudah diketahui
(mis. shared mutable security objects — saran ronde 7 yang belum
dikerjakan). Tidak ada fixture baru, tidak ada angka eval yang berubah.
