// Package web holds the embedded dashboard assets.
package web

import "embed"

// Assets is the single-page dashboard served by the API.
//
//go:embed index.html styles.css app.js
var Assets embed.FS
