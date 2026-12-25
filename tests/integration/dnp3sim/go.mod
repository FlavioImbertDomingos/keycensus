module dnp3sim

go 1.24

require github.com/cB-Sigma/dnp3 v0.0.0

// CI clones github.com/cB-Sigma/dnp3 at a pinned commit next to this folder (see .github/workflows/ci.yml).
replace github.com/cB-Sigma/dnp3 => ../cbs
