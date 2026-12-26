module github.com/Cloison-OS/cloisonos

go 1.26

// Module cryptographique FIPS 140-3 de Go, inscrit dans le binaire (profil TLS,
// ADR-0009) : TLS 1.3 en AES-GCM seulement ; cloison-apid refuse de démarrer sans lui.
godebug fips140=on

// Analyse YAML de cloison-init, exécutée dans un processus sans privilège.
// Dépendance hors de golang.org/x, vendorisée (vendor/) et admise par la CI.
require go.yaml.in/yaml/v3 v3.0.6
