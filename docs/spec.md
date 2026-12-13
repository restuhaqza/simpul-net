# Spesifikasi Simpul (ringkasan P0)

Simpul mengelola policy VPN IPsec sebagai kode. Operator menulis satu file intent
YAML, `simpul validate` memeriksanya, dan fase berikutnya merender serta menerapkan
konfigurasi ke perangkat. Tool berjalan sebagai satu binary tanpa server.

## Model intent

| Bagian | Isi | Aturan |
| --- | --- | --- |
| `devices` | firewall/VPN gateway: `name`, `site`, `vendor`, `address` | nama unik, `site` wajib |
| `prefixes` | subnet: `name`, `cidr`, `site`, `tags` | nama unik, `cidr` harus valid |
| `groups` | kumpulan prefix: `name`, `owner`, `selector`, `description` | `owner` wajib, `selector` wajib dan tidak boleh kosong hasilnya |
| `tunnels` | IPsec tunnel: `name`, `psk_ref`, `terminations` | tepat dua termination, device harus ada |
| `policies` | rule berurutan: `name`, `order`, `action`, `source`, `destination`, `services`, `tunnel` | `action` = `allow`/`deny`, source/destination = nama grup atau `any` |

Contoh lengkap ada di `testdata/intent.yaml`.

## Bahasa selector

Selector memilih prefix berdasarkan tag dan site:

```
expression := or
or         := and { "OR" and }
and        := not { "AND" not }
not        := "NOT" not | primary
primary    := ("tag:" | "site:") nilai | "(" expression ")"
```

Kata kunci tidak peka huruf besar/kecil. Contoh: `tag:prod AND tag:app-tier`,
`site:hq AND NOT tag:office`, `(tag:db OR tag:web) AND site:hq`.

Hasil selector yang kosong adalah **error**, bukan grup kosong. Grup tanpa prefix
akan memperlebar atau mempersempit policy secara diam-diam, jadi lebih baik gagal.

## Aturan bawaan

Aturan ini berjalan tanpa perangkat (`internal/policy`), jadi bisa diuji dan
dijalankan di CI:

| Kode | Aturan |
| --- | --- |
| `policy.allow_any_any` | policy `allow` tidak boleh memakai `any` untuk source dan destination sekaligus |
| `policy.allow_services_required` | policy `allow` wajib menyebut service eksplisit (`tcp/443`), bukan `any` |
| `group.owner_required` | setiap grup wajib punya `owner` |
| `policy.duplicate_allow` | dua policy `allow` tidak boleh punya `order` dan selector yang sama |

Validasi referensi silang (`internal/intent`) memakai kode `intent.duplicate_name`,
`device.missing_site`, `prefix.invalid_cidr`, `group.missing_selector`,
`tunnel.termination_count`, `tunnel.unknown_device`, `policy.unknown_group`,
`policy.unknown_tunnel`, dan `policy.invalid_action`.

## CLI

```
simpul validate <intent.yaml>   validasi intent, tampilkan hasil resolusi grup
simpul version                  cetak versi
```

`validate` keluar dengan kode 0 bila intent valid, 1 bila ada masalah, dan 2 bila
pemakaian perintah salah.

## Penyimpanan

SQLite lewat `modernc.org/sqlite`, sehingga tetap tanpa CGO. Tabel inti: `devices`,
`prefixes`, `groups`, `group_members`, `tunnels`, `terminations`, `policies`,
`snapshots`, `audit_log`. Migrasi bernomor dan dilacak dengan `PRAGMA user_version`;
skema baru ditambahkan sebagai entri baru di `internal/store/schema.go`.

## Fase

- **P0 (sekarang):** model intent, validasi, resolusi selector, aturan policy,
  skema database, kontrak driver, CLI `validate`.
- **P1:** renderer FortiOS, driver nyata, `plan`/`apply`, API HTTP, audit ke DB.
- **P2:** drift detection, rollback, multi-vendor.
