# SelfAuth

`SelfAuth` is an experimental project currently in its foundational bring-up phase. Designed as part of the `jelius.dev` self-hosted infrastructure, it aims to act as an authoritative gateway to unify disparate authentication models across multiple self-hosted services, including Immich, Jellyfin, and custom internal applications.

---

## Architectural Vision

In a heavily self-hosted environment, managing separate credential stores, session lifecycles, and disparate authentication protocols for every individual service introduces unnecessary friction and surface area.

The goal of `SelfAuth` is to establish absolute authority over authentication:

* **Single Sign-On (SSO):** Authenticate once against the `SelfAuth` gateway to transparently establish sessions across downstream deployments.
* **Internal Access Control:** Maintain internal API keys and permission mappings within the service directory for native and third-party integrations.
* **Minimal Resource Footprint:** Engineered as a Swift and C hybrid service powered by the `facil.io` event engine for low-latency execution on Linux infrastructure.

---

## Current Status

The project is currently in the active prototyping and engine-bring-up stage. We have successfully established:

* A clean C-to-Swift boundary.
* A high-performance HTTP request handling loop using `facil.io`.

The core token validation logic, session stores, and downstream service integration routing are currently being designed and implemented.

---

> [!WARNING]
> **Spaghetti code ahead.** This codebase mixes multiple languages for very specific reasons:
> - **Rust** to pack web assets directly into `.rodata`
> - **Swift** for clean syntax and straightforward memory management
> - **C** to avoid Foundation and the typical Swift ecosystem bloat
>
> The architecture is intentionally unconventional—if you aren't an experienced developer, just looking at the code structure might give you a seizure.

## Build & Development

### 1. Install Dependencies

Install the required system packages and toolchains:

```bash
sudo dnf install -y \
    glibc-devel \
    swift-lang \
    clang \
    cmake \
    ninja-build \
    openssl-devel \
    jq \
    rust \
    nodejs
```

Download the standalone Tailwind CSS CLI binary and install it to `/usr/local/bin` or any path of your choice (make sure it's in $PATH though):

```bash
ARCH=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
sudo curl -fsSL "https://github.com/tailwindlabs/tailwindcss/releases/latest/download/tailwindcss-linux-${ARCH}" -o /usr/local/bin/tailwindcss
sudo chmod +x /usr/local/bin/tailwindcss
```

### 2. Configure & Build

```bash
git clone --recurse-submodules https://git.jelius.dev/jelius-sama/SelfAuth.git
cd SelfAuth

# Install frontend dependencies
npm ci --prefix ./lib/web

# Configure the build directory with CMake
cmake -B build -DCMAKE_BUILD_TYPE=Debug -G Ninja

# Build the static executable
cmake --build build
```

### 3. Run

```bash
# Run the server binary
./build/SelfAuth
```

## License

This project is free software; you can redistribute it and/or modify it under the terms of **GNU Affero General Public License v3.0 or later** (AGPL-3.0-or-later) License.
See the [LICENSE](./LICENSE) file for details.
