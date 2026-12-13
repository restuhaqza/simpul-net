# simpul

Simpul adalah tool manajemen policy VPN IPsec berbasis kode: definisi policy disimpan sebagai konfigurasi yang bisa di-review dan di-version control, lalu diterapkan oleh satu binary tanpa runtime tambahan. Proyek ini masih tahap awal (fase P0: model intent, validasi, dan resolusi grup), jadi struktur, perintah, dan format konfigurasi masih bisa berubah.

## Build dan uji

```sh
go build ./...
go test ./...
```

Binary ada di `./simpul` setelah `go build -o simpul ./cmd/simpul`.

## Perintah

```sh
simpul validate testdata/intent.yaml   # validasi intent dan tampilkan resolusi grup
simpul version                         # cetak versi
```

`validate` melaporkan referensi yang menggantung (policy ke grup yang tidak ada,
tunnel tanpa dua termination, termination ke device yang tidak ada), aturan policy
bawaan, dan grup yang selectornya tidak memilih prefix apa pun. Kode keluar 0 bila
valid, 1 bila ada masalah, 2 bila pemakaian perintah salah.

## Struktur

```
cmd/simpul        CLI: validate, version
internal/intent   tipe intent, loader YAML, validasi referensi silang
internal/resolve  bahasa selector grup dan resolusi prefix
internal/policy   aturan bawaan yang bisa diuji tanpa perangkat
internal/store    SQLite (modernc.org/sqlite) dan migrasi skema
internal/driver   kontrak Read/Plan/Apply dan implementasi fake
internal/render   kerangka renderer perangkat (TODO)
internal/api      kerangka API HTTP (TODO)
internal/audit    kerangka jejak audit (TODO)
testdata          contoh intent dan golden file resolusi
docs/spec.md      ringkasan spesifikasi
```

Spesifikasi dan aturan lengkap ada di [docs/spec.md](docs/spec.md).
