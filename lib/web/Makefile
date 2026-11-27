# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>

.PHONY: all clean

all: lint dist/index.html pages dist/main.js dist/styles.css

build dist:
	mkdir -p $@

build/main.js: main.tsx | build
	npx babel main.tsx \
		--out-file build/main.js \
		--presets @babel/preset-typescript \
		--plugins @solidjs/babel-plugin

PAGE_SOURCES := $(wildcard pages/*.tsx)
PAGE_OUTPUTS := $(patsubst pages/%.tsx,build/pages/%.js,$(PAGE_SOURCES))

.PHONY: pages
pages: $(PAGE_OUTPUTS)

build/pages/%.js: pages/%.tsx
	mkdir -p $(dir $@)
	npx babel $< \
		--out-file $@ \
		--presets @babel/preset-typescript \
		--plugins @solidjs/babel-plugin

dist/main.js: build/main.js $(PAGE_OUTPUTS) | dist
	npx esbuild build/main.js \
		--bundle \
		--format=esm \
		--splitting \
		--entry-names=main \
		--chunk-names=chunks/[name]-[hash] \
		--minify \
		--outdir=dist

dist/index.html: index.html dist/styles.css | dist
	cp index.html dist/index.html

dist/styles.css: styles/input.css main.tsx $(PAGE_SOURCES) | dist
	tailwindcss --input styles/input.css --output dist/styles.css --minify

.PHONY: lint

lint:
	npx tsc --noEmit

clean:
	rm -rf build dist
