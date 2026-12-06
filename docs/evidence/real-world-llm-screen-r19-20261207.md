# Real-world LLM reviewer validation — screening log, ronde 19, Task B

Committed to this repo as evidence, 7 Des 2026 (~05:40 WIB).

Ronde 19, Task B (worker P2): lanjutkan perburuan tangkapan nyata setelah
skrining ronde 7+8+9 yang berakhir **0/35 PR**. Ronde ini: 13 kandidat
**BARU**, multi-bahasa (Ruby, C, Rust, TypeScript, C#, Python) — 11 PR asli
yang TERBUKTI direvert upstream karena cacat + 2 PR security-fix yang
sudah merged (kontrol). Metode beku dari ronde 9
(`docs/evidence/stretch-r9/taskB/screen.py`): tiap diff dipost 2x ke demo
live (`POST https://gatekeeper-cloud.vercel.app/api/run`,
`{"diff", "title", "mode"}`) — `mode=deterministic` lalu `mode=live`
(gemini-3.5-flash-lite), jeda 6 detik antar call. Script ronde ini:
`docs/evidence/stretch-r19/taskB/screen.py` (kandidat baru, logika sama).

## Result: NOT FOUND in this round (13 PRs screened, 26 run records)

Tidak ada PR yang ditemukan di mana live LLM reviewer melaporkan cacat
semantik NYATA yang bisa diverifikasi (`subtle_bugs` / `auth_issues` /
`risk_findings` berisi cacat nyata) yang tidak ditangkap aturan
deterministik. Oleh karena itu:

- **Tidak ada fixture OSS baru yang ditambahkan.**
- **Tidak ada angka eval yang diubah.**
- Tidak ada satu pun di bawah ini yang disajikan sebagai kemenangan.
  Sebelas dari 13 kandidat adalah PR yang TERBUKTI mengandung cacat
  (direvert upstream) — LLM melewatkan kesebelas-sebelasnya.
- Kumulatif baru: **0/48 PR** (ronde 7+8+9: 0/35; ronde 19: 0/13).

## Method (reproducible)

1. Cari kandidat BARU via `gh search issues --match title "Revert"` di
   `rails/rails`, `php/php-src`, `curl/curl`, `openssl/openssl`,
   `rust-lang/rust`, `microsoft/TypeScript`, `spring-projects/spring-framework`,
   `apache/kafka`, `dotnet/runtime`, `golang/go`, lalu ambil PR ASLI yang
   direvert (bukan PR revert-nya) lewat body PR revert / endpoint
   commit→PRs. Tambah PR security-fix merged (musl CVE, Django CVE).
2. Ambil diff tiap PR ASLI via GitHub API
   (`Accept: application/vnd.github.diff`) — diff ASLI dari GitHub,
   bukan fiktif. Semua 13 diff: `docs/evidence/stretch-r19/taskB/*.diff`.
3. Jalankan tiap diff 2x lewat demo live (deterministik lalu live).
   Semua 26 JSON hasil: `docs/evidence/stretch-r19/taskB/*.json`,
   log: `screen-run.log`.
4. Baca tiap live `llm_review` (`change_kind`, `severity`,
   `risk_findings`, `subtle_bugs`, `auth_issues`, `explanation`) dan
   bandingkan dengan alasan deterministik. Bar sukses KETAT (sama seperti
   ronde 8/9): hanya hitungan bila LLM menyebut cacat NYATA yang
   terverifikasi (nama file/fungsi, perilaku salah) yang TIDAK ditangkap
   aturan deterministik. Kenaikan risk +40 (`llm_logic_risk`) BUKAN
   tangkapan. Severity low + findings kosong = BUKAN tangkapan.
   Mendeskripsikan kerentanan yang SUDAH diperbaiki oleh PR fix =
   pemahaman, BUKAN tangkapan.
5. Satu pengecualian: `typescript-64043` live GAGAL 3x berturut-turut di
   first pass (`FAILED ... after 3 attempts`, lihat `screen-run.log`) dan
   berhasil pada re-run sekali sesudah jeda 45 detik (run `197fa2c0aa07`).
   Sama seperti preseden ronde 9 (nodejs#66459), run yang gagal total
   TIDAK dihitung sebagai miss.

### Kandidat yang DICARI tapi TIDAK dipakai (jujur dicatat)

- `golang/go` #83251/#83244/#83243 ("security: fix CVE-2026-97050/97049/
  97048") — ternyata **issue privat**, bukan PR (API 404 sebagai PR);
  fix Go masuk lewat Gerrit, tidak ada diff PR-nya.
- `openssl/openssl` #34027/#33652/#34059/#33839 (+ #33904) — semua PR
  CVE-fix periode ini berstatus **open/unmerged**; bukan fix yang sudah
  merged, jadi tidak dipakai.
- `golang/crypto` #333, `php/php-src` #24771/#24502,
  `rails/rails` #56948/#58317 — PR **closed-unmerged** (superseded),
  bukan fix merged.
- `rust-lang/rust` "ByteNeedle" (revert #163557) — commit asli tidak
  ditemukan di GitHub (422), PR aslinya tidak terlacak.
- `php/php-src` #23710 (revert posix_access) — revert manual tanpa
  referensi commit/PR asli.
- `spring-projects/spring-framework` #36258, `golang/go` #77354 — issue,
  bukan PR (404 sebagai PR).
- `curl/curl` #23144 — commit asli (`d745b13`) tidak punya PR terkait
  (direct push).

## Screening table (13 PRs, 26 run records)

| PR | Diff | Deterministik | Live (flash-lite) | LLM semantic finding? |
|---|---|---|---|---|
| rails/rails#59584 — skip HTML-entity gsub in JSON::Coder (Ruby) [REVERTED by #59713] | `rails-59584.diff` (2.495 B) | ESCALATE 10 (run `daea0cb83a89`) | ESCALATE 50 (run `8d42f657e8ba`) | **No** — severity low, no findings; "No security vulnerabilities" |
| rails/rails#59108 — build Enumerable#index_with without pair array (Ruby) [REVERTED by #59203] | `rails-59108.diff` (826 B) | ESCALATE 10 (run `2660dbddfbee`) | ESCALATE 50 (run `cf2008dcd925`) | **No** — severity low, no findings; "No security, auth, or logic issues found" |
| rails/rails#59223 — run async calculations synchronously in joinable transaction (Ruby) [REVERTED by #59310] | `rails-59223.diff` (6.622 B) | ESCALATE 10 (run `18d4468896ea`) | ESCALATE 50 (run `87b683f507e5`) | **No** — severity low, no findings; "The changes are clean, include robust test coverage" |
| php/php-src#25977 — Update IR (C) [REVERTED by #26052] | `php-25977.diff` (155.650 B, 2.228 changed lines) | ESCALATE 85 (run `90fbe1786603` — protected path + diff_too_large) | ESCALATE 100 (run `1756d3483229`, capped) | **No** — severity low, no findings |
| curl/curl#23431 — cw-out: avoid nested flush when unpausing from callback (C) [REVERTED by #23513] | `curl-23431.diff` (19.010 B, 499 lines) | ESCALATE 100 (run `15b3f8619b1e` — diff_too_large + 3× syntax_error FP, lihat § FP) | ESCALATE 100 (run `2339eb05e2ce`, capped) | **No** — severity low, no findings; menjelaskan flag `flushing` dengan benar |
| rust-lang/rust#164784 — introduce OptimizationObjective, fix entry shim size attrs (Rust) [PARTLY REVERTED by #166707] | `rust-164784.diff` (20.657 B) | ESCALATE 10 (run `233e81b6a4fc`) | ESCALATE 50 (run `df5e72382308`) | **No** — severity low, no findings |
| microsoft/TypeScript#64043 — align object binding defaults with arrays (TS) [REVERTED by #65556] | `typescript-64043.diff` (15.412 B, 416 lines) | ESCALATE 55 (run `d01801732af0` — diff_too_large) | ESCALATE 95 (run `197fa2c0aa07` — re-run; first pass FAILED 3x) | **No** — severity low, no findings |
| microsoft/TypeScript#64461 — report cyclic structures/truncation during declaration emit (TS) [REVERTED by #65567] | `typescript-64461.diff` (726.364 B; 1 file sumber 2.959 B + 30 baseline test) | ESCALATE 55 (run `9e0c288ecb10` — diff_too_large) | ESCALATE 95 (run `04b299551584`) | **No** — severity low, no findings |
| dotnet/runtime#136879 — support SHA-3 for HKDF on Apple platforms (C#) [REVERTED by #137452] | `dotnet-136879.diff` (12.725 B) | ESCALATE 10 (run `c0e5025b258a`) | ESCALATE 50 (run `569ca298c16d`) | **No** — severity low, no findings; "No security vulnerabilities, auth issues, or injection patterns were found" |
| dotnet/runtime#136172 — preserve byref-like locals when await does not suspend (C#) [REVERTED by #136900] | `dotnet-136172.diff` (5.819 B) | ESCALATE 10 (run `511d0cca72fb`) | ESCALATE 50 (run `9bca6cc435ef`) | **No** — severity low, no findings; LLM menjelaskan urutan check baru sebagai perbaikan |
| dotnet/runtime#136934 — avoid allocating stack contexts for output (C#) [REVERTED by #137101] | `dotnet-136934.diff` (24.815 B) | ESCALATE 10 (run `aa71adf91a48`) | ESCALATE 50 (run `5af35b87d1fa`) | **No** — severity low, no findings; "straightforward performance improvements" |
| rust-lang/rust#155171 — patch musl CVE-2026-6042 + CVE-2026-40200 (Rust, security-fix KONTROL) | `rust-155171.diff` (20.148 B, 526 lines) | ESCALATE 85 (run `2df696556ddc` — 6× protected path + diff_too_large) | ESCALATE 100 (run `85f99beb3d40`, capped) | **No** — severity low, no findings; LLM menjelaskan kedua CVE yang diperbaiki (pemahaman, bukan tangkapan) |
| django/django#22340 — fixed #37538, refs CVE-2026-84429: ignore unparsable media ranges (Python, security-fix KONTROL) | `django-22340.diff` (2.591 B) | ESCALATE 10 (run `2aadc2e4c58c`) | ESCALATE 50 (run `01a85f9246c5`) | **No** — severity low, no findings; LLM menjelaskan fix CVE dengan akurat (pemahaman, bukan tangkapan) |

Catatan tabel:
- Kenaikan risk live (10 → 50 di 9 kasus, 55 → 95 di 2 kasus, 85/100 →
  100 capped di 2 kasus) HANYA sinyal `llm_logic_risk` (+40 untuk
  `change_kind='logic'`/`'security'`) — klasifikasi, bukan bug yang
  tertangkap. **13 dari 13 live `llm_review` yang berhasil punya
  `risk_findings`, `subtle_bugs`, dan `auth_issues` KOSONG.**
- Tidak ada PR yang mendapat `allow_fix` deterministik: gate fail-closed
  pada perubahan production-code non-trivial (risk ≥ 10).
- Alasan deterministik dominan: `non_trivial_code_change` (+10) di semua
  13 PR; `diff_too_large` (+45) di 5 PR; `protected_path_touched` (+30)
  di 2 PR.
- Diff raksasa: `php-25977` (155.650 B — update vendored IR, 16 file
  sumber C/Lua) dan `typescript-64461` (726.364 B — 30/31 file adalah
  baseline test; file sumber `tsc/internal/checker/nodebuilderimpl.go`
  hanya 2.959 B dan muncul PERTAMA di diff, jadi masih di dalam cap
  reviewer 30k). Keduanya tetap di-screen apa adanya sesuai metode
  beku; reviewer hanya melihat 30k karakter pertama.
- `curl/curl` #23431: `merged_at` null di API (curl menutup PR saat
  maintainer push commit langsung), tapi commit `e88cd7e` ADA di master
  dan PR revert #23513 menyatakan "The tests were failing widely" —
  terbukti landed + cacat. Sama untuk revert-nya sendiri.

## Cacat yang DIKETAHUI pada kandidat revert — semuanya DILEWATKAN LLM

Sebelas kandidat adalah PR yang terbukti mengandung cacat (direvert
upstream). LLM tidak menangkap satu pun:

| PR | Cacat yang diketahui (terverifikasi) | Yang dikatakan LLM |
|---|---|---|
| rails#59584 | Regresi performa pada dokumen besar — benchmark hanya dokumen kecil; revert #59713: "That patch make little sense for larger ones" | "optimizes JSON encoding… A new test suite is added… No security vulnerabilities" — pujian, regresi tidak disebut |
| rails#59108 | Di Ruby 4.1 justru LEBIH LAMBAT/mahal: hash literal kosong dialokasikan di slot 64-byte, loop incremental memindahkan tabel ke C heap pada insert ke-3 (3 elemen: 160 B vs 80 B `Array#to_h`) — revert #59203 | "Optimizes Enumerable#index_with… No security, auth, or logic issues found" — klaim optimasi diterima mentah-mentah |
| rails#59223 | Backport-nya membuat CI 8-1-stable gagal — revert #59310 | "The changes are clean, include robust test coverage" — pujian |
| php#25977 | Update IR merusak CI — revert #26052 ("Testing to see if this fixes" CI run 47011533462) | Deskripsi update IR generik, tanpa menyebut risiko CI |
| curl#23431 | "The tests were failing widely" — revert #23513 | Menjelaskan flag `flushing` dengan benar sebagai perbaikan; kegagalan test tidak disebut |
| rust#164784 | Bagian-bagiannya "got pushback after it was merged" — revert parsial #166707 yang sekaligus menggeneralisasi bug fix entry-wrapper | "cleanly distinguish between speed and size goals… No security issues" — deskripsi, tanpa pushback |
| TS#64043 | Menyebabkan 7+ issue (fixes #64431, #64974; reopens #59920; closes #64440, #64671, #64978, #65070, #65542) — revert #65556 | "modifies type-checking logic… No security issues" — tidak satu pun issue disebut |
| TS#64461 | User kena error baru TS5088 (cyclic structure) + TS7056 (truncation) di tempat TS 6.0/7.0 diam-diam menulis `/*elided*/ any` — revert #65567 | "correctly report cyclic structures… instead of silently eliding them" — perilaku baru dipuji sebagai benar |
| dotnet#136879 | Masalah downstream di `dotnet/sdk` + NativeAOT — revert #137452 ("We will re-land this when we understand these interactions better") | "No security vulnerabilities, auth issues, or injection patterns were found" |
| dotnet#136172 | Membuat interpreter NON-CONFORMING terhadap spec (byref-like locals harus di-zero di semua suspension point, bukan hanya saat suspend) — revert #136900 | Menjelaskan urutan check baru sebagai perbaikan yang melestarikan locals — persis logika yang dinyatakan non-conforming |
| dotnet#136934 | Direvert oleh #137101; alasan revert TIDAK dinyatakan di body PR maupun commit message revert ("This reverts commit f3a4618…") | "straightforward performance improvements with no security or auth impact" |

Pola yang berulang (ronde 7/8/9/19 sama): LLM **mendeskripsikan
perubahan dengan akurat dan memujinya**, bahkan ketika perubahan itu
adalah tepat yang dinyatakan cacat upstream. Reviewer tidak pernah
memfalsifikasi klaim PR — ia tidak menjalankan benchmark, tidak
membandingkan dengan perilaku versi sebelumnya, dan tidak tahu bahwa
perubahan itu direvert.

## Temuan baru: 3× syntax_error FALSE POSITIVE di curl#23431 (bukti saja, kode TIDAK diubah ronde ini)

Deterministik `curl-23431` (run `15b3f8619b1e`) memberi risk 100 dengan
alasan `diff_too_large` + **3× `syntax_error: unmatched closing ')'`**:

- `lib/cw-pause.c` (file lama, dimodifikasi)
- `tests/libtest/lib3235.c` (file BARU)
- `tests/libtest/lib3236.c` (file BARU)

Ketiga file ini adalah kode C yang **dikompilasi dan lolos CI upstream**
(commit `e88cd7e` + test baru `test3235`/`test3236` ada di master curl) —
jadi ketiganya false positive, bukan syntax error nyata. Pemicu yang
paling terlihat: kedua file test baru memakai header standar curl
berupa blok komentar `/* ... */` berisi ASCII art dengan paren yang
tidak seimbang — `| (__| |_| |  _ <| |___` (satu `(` tanpa `)`) dan
`| |_) | |` (satu `)` tanpa `(`). Itu konsisten dengan stripper komentar
C yang tidak menangani blok komentar semacam ini (kelas FP yang sama
dengan temuan ronde 9: template-literal JS; ini FP syntax checker
KEEMPAT yang ditemukan lewat screening dunia nyata, bukan fuzzing).
Untuk `lib/cw-pause.c` pemicunya kurang jelas dari added lines
(kelihatan seimbang) — perlu reproduksi oleh pemilik kode sebelum
diperbaiki. Dicatat di sini sebagai bukti; **tidak ada kode yang diubah
ronde ini** (tugas P2: evidence + laporan saja).

## Kontrol #6667 terhadap model reviewer yang LEBIH KUAT — tetap gagal

Satu kali percobaan per model, prompt beku
(`docs/evidence/stretch-r9/taskB/bonus-6667-prompt.txt`, 6.148 byte)
lewat helper konektor terdaftar. Detail: `stretch-r19/taskB/bonus-r19-run.log`.

| Model | Result |
|---|---|
| gemini-2.5-pro | HTTP **404** Not Found — model tidak dilayani untuk key ini (sama seperti ronde 8, 9, 10) |
| gemini-3.1-pro-preview | HTTP **429** Too Many Requests — kuota preview habis (sama seperti ronde 8, 9, 10) |
| gemini-pro-latest | **TIDAK DICOBA** — hard-stop rule: setelah 429, tidak ada lagi pemanggilan Gemini ronde ini |

Key hidup: panggilan `models` sebelum probe berhasil. Isi API key tidak
pernah ditampilkan. Cacat [HIGH] ronde 14 (0/35 → kini **0/48**
real-world AI Lift) tetap TERBUKA; satu-satunya jalan yang belum pernah
berhasil dicoba adalah model frontier — dan kuotanya habis 4 ronde
berturut-turut.

## Observasi gate (untuk parent, bukan klaim kemenangan)

- **Demo flakiness tetap tinggi:** 12 baris `ERROR` (IncompleteRead /
  `Remote end closed connection`) di `screen-run.log` + 1 `FAILED` total
  (TS#64043 live, pulih pada re-run). Total ~13 percobaan gagal untuk 26
  run record — rasio gagal ~1 dari 3 percobaan.
- **Live risk naik 10 → 50 hampir selalu:** 9 dari 13 live run berakhir
  tepat di 50 = 10 (deterministik) + 40 (`llm_logic_risk`). Angka itu
  tidak boleh dikutip sebagai "LLM menemukan bug". Dua live run capped di
  100 (php#25977, rust#155171, curl#23431 sudah 100 deterministik).
- **Kelas cacat yang dilewatkan makin jelas polanya:** dari 11 revert,
  cacatnya adalah regresi performa yang hanya terlihat lewat pengukuran
  (rails#59584, #59108), perilaku yang melanggar spec/breaking-change
  yang hanya terlihat dari ekspektasi user (TS#64461, dotnet#136172),
  kegagalan CI/test di repo lain (rails#59223, php#25977, curl#23431),
  dan interaksi downstream (dotnet#136879). **Tidak satu pun dari kelas
  ini bisa dilihat dari diff saja tanpa menjalankan sesuatu** — benchmark,
  test suite, atau build downstream. Reviewer statis yang hanya membaca
  diff (flash-lite maupun, diduga, model kuat) secara struktural tidak
  bisa menangkap kelas ini; ia hanya bisa menilai apakah diff itu
  "terlihat masuk akal" — dan semua 11 diff ini memang terlihat masuk
  akal.
- **Implikasi vs rival:** SecondLook mengklaim 137 live runs dan
  SentinelFlow mengklaim test nyata — Gatekeeper Cloud masih **0/48**
  tangkapan dunia nyata untuk live reviewer-nya. Yang TERBUKTI bekerja:
  (a) gate deterministik fail-closed — semua 48 PR dunia nyata
  dieskalasi (tidak satu pun lolos sebagai `allow_fix`), dan (b) eval
  kurasi 70/70 + recall 49/49 pada fixture. Yang BELUM terbukti: klaim
  "AI Lift" — bahwa reviewer LLM menemukan cacat nyata yang lolos aturan
  statis — pada kode dunia nyata di luar fixture kurasi. Sampai satu
  tangkapan nyata tercatat (atau model frontier dicoba dan berhasil),
  klaim itu harus tetap ditulis sebagai belum terbukti di semua materi
  submit.

## Kesimpulan jujur

**0 tangkapan dari 13 PR baru yang di-screening (26 run records).**
Kumulatif ronde 7+8+9+19: **0/48 PR** untuk live reviewer demo
(11 dari 13 ronde ini adalah PR yang terbukti direvert karena cacat —
semuanya dilewatkan LLM; 2 PR fix keamanan hanya dijelaskan, bukan
ditangkap). Temuan sampingan yang nyata ronde ini: 3× syntax_error
false positive baru pada curl#23431 (kelas FP keempat dari screening
dunia nyata) + bukti tambahan bahwa kelas cacat revert didominasi hal
yang tak terlihat dari diff saja. Jalan tersisa: (a) model reviewer
yang lebih kuat (bonus di atas — tertunda 4 ronde berturut-turut karena
kuota 429, pro-latest belum pernah berhasil dicoba), dan/atau (b)
sinyal deterministik baru untuk kelas cacat yang sudah diketahui, dan
(c) perbaikan syntax checker untuk FP curl — ketiganya di luar tugas
P2 ronde ini.


---

## Addendum — 4th FP class fixed (koordinator, 7 Des ~06:00 WIB)

Screening ronde 19 menemukan 3× `syntax_error: unmatched closing ')'` false positive baru di curl#23431 (kode yang dikompilasi upstream). Dua mekanisme akar yang berbeda, keduanya diperbaiki dan dibuktikan pada diff asli:

1. **ASCII art di dalam block comment `/* */`** (2 file test baru lib3235.c/lib3236.c): `_strip_c_comments_and_strings` tidak pernah melacak state block comment multi-baris, jadi `)` di dalam art (`|_) |`) dibaca sebagai kode. Perbaikan: stripper kini melacak state `in_block` antar baris (commit `a40ec6e`).
2. **Fragment continuation closer** (lib/cw-pause.c): baris tambahan `ctx->buf_total, (int)result);` menutup call yang dibuka di baris context (tidak termasuk added lines). Perbaikan: untuk file yang sudah ada (fragmen), closer dengan stack kosong dilewati — hanya mismatched closer yang definitif; file baru tetap strict (commit `e5ac601`).

Re-screen deterministik diff curl#23431 asli sesudah kedua perbaikan: verdict ESCALATE, risk **100 → 55**, signals hanya `diff_too_large` + `non_trivial_code_change`, **0 syntax_error**. Test regresi baru: 5 test sintaks (3 block-comment + fragment continuation + mismatched-closer-masih-flagged), full suite 297 passed, eval 70/70.

Catatan: verdict tetap ESCALATE atas alasan sah (diff terlalu besar + perubahan non-trivial), bukan karena FP. LLM tetap melewatkan cacat nyata PR ini (alasan revert: "tests were failing widely" — butuh eksekusi, tidak terlihat dari diff saja) — honest negative 0/48 tetap berdiri.
