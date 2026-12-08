package ui

import (
	"embed"
	"io/fs"
)

//go:embed static/*
var rawFS embed.FS

// StaticFS retorna o sistema de arquivos embutido da interface web (raiz em static/).
func StaticFS() fs.FS {
	sub, err := fs.Sub(rawFS, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
