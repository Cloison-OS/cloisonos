module github.com/Cloison-OS/cloisonos

go 1.26.0

// Module cryptographique FIPS 140-3 de Go, inscrit dans le binaire (profil TLS,
// ADR-0009) : TLS 1.3 en AES-GCM seulement ; cloison-apid refuse de démarrer sans lui.
godebug fips140=on

require golang.org/x/crypto v0.62.0

require golang.org/x/sys v0.51.0 // indirect
