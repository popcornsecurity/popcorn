package popcornkernels

import "embed"

// FS embeds the built-in Popcorn Kernels catalog (kernels/ and packs/).
//
//go:embed kernels packs
var FS embed.FS
