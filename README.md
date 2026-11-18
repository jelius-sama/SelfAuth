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

## Build & Development

```bash
# Install dependencies
dnf install glibc-devel \
        swift-lang \
        clang \
        cmake \
        ninja \
        openssl-devel
```

```bash
# Configure the build directory with CMake
cmake -B build -DCMAKE_BUILD_TYPE=Debug -G Ninja

# Build the static executable
cmake --build build

# Run the server binary
./build/SelfAuth
```
