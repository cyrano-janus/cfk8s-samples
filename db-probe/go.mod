module db-probe

// Nicht die Sprachversion, sondern die Mindest-Toolchain — und hier wiegt sie
// schwerer als anderswo: die Probe wird LOKAL gebaut und als fertiges Programm
// mit dem binary_buildpack gepusht (manifest.yml). Was die Toolchain an
// Standardbibliothek einbackt, laeuft genau so im Cluster; kein Buildpack
// baut das spaeter neu.
//
// Unter 1.26.10 traegt die Standardbibliothek Luecken, die OSV fuer die
// jeweilige Version fuehrt - fuer das zuvor hier gebaute go1.22.2 sind es 76.
// Ab 1.26.10 waren es null; seither sind neue dazugekommen: govulncheck meldet
// am 2026-12-17 fuer 1.26.10/1.26.11 u. a. GO-2026-6859 (net/http) und
// GO-2026-7037/7039/7049/7051/7052, alle behoben in 1.26.12. GOTOOLCHAIN=auto
// laedt die Toolchain anhand dieser Zeile nach, ein lokal installiertes
// aelteres Go genuegt also nicht mehr stillschweigend.
go 1.26.12
