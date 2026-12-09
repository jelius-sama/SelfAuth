/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import Handler
import Web
import Shim

private var isHandleRegistryInitialized: Swift.Bool = false
private var isDynamicRegistryInitialized: Swift.Bool = false

internal var HandleRegistry:
    Dictionary<String, Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>> = {
        isHandleRegistryInitialized = true

        var routes:
            Dictionary<String, Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>> =
                [
                    // SPA entry routes (all serve index.html; SolidJS handles client routing)
                    string.new("/_selfauth"): [
                        Method.GET: Handler.web.home
                    ],
                    string.new("/_selfauth/"): [
                        Method.GET: Handler.web.home
                    ],
                    string.new("/_selfauth/pow"): [
                        Method.GET: Handler.web.home
                    ],
                    string.new("/_selfauth/otp"): [
                        Method.GET: Handler.web.home
                    ],
                    string.new("/_selfauth/error"): [
                        Method.GET: Handler.web.error
                    ],
                    string.new("/_selfauth/blocked"): [
                        Method.GET: Handler.web.blocked
                    ],

                    // Auth API
                    string.new("/_selfauth/api/validate"): [
                        Method.GET: Handler.auth.validateClient
                    ],
                    string.new("/_selfauth/api/sign-in"): [
                        Method.POST: Handler.auth.signIn
                    ],
                    string.new("/_selfauth/api/pow"): [
                        Method.GET: Handler.auth.getPoWChallenge,
                        Method.POST: Handler.auth.validatePoWChallenge,
                    ],
                    string.new("/_selfauth/api/otp"): [
                        Method.POST: Handler.auth.verifyOtp
                    ],
                    string.new("/_selfauth/api/logout"): [
                        Method.POST: Handler.auth.logout
                    ],
                ]

        if let assets = Web.assets {
            for i in 0..<Web.count {
                let asset = assets[i]
                guard let path = asset.path, let data = asset.data else {
                    continue
                }

                let rawPath = Swift.String(cString: path)
                if rawPath == "/index.html" {
                    continue
                }

                routes[string.new("/_selfauth/static" + rawPath), default: [:]][.GET] = { r in
                    guard let req = r?.assumingMemoryBound(to: Request.self).pointee,
                        let ctx = req.Context
                    else {
                        return result.err("empty request pointer received")
                    }

                    Server.setHeader(ctx, "X-Content-Type-Options", "nosniff")
                    Server.setHeader(ctx, "Cache-Control", "public, max-age=3600")
                    Server.staticBytes(ctx, 200, data, asset.len, asset.mime)
                    return result.ok_ptr(nil)
                }
            }
        }

        return routes
    }()

internal var DynamicHandleRegistry: Array<DynamicRouteHandle> = {
    isDynamicRegistryInitialized = true

    return [
        DynamicRouteHandle(
            Path: string.new("/api/{test}/handler"),
            Method: [
                Method.GET: TestHandler.get
            ])
    ]
}()

func destroyRouteRegistry() {
    if isHandleRegistryInitialized {
        let keys = Array<String>(HandleRegistry.keys)
        HandleRegistry.removeAll(keepingCapacity: false)
        for var key in keys {
            string.destroy(&key)
        }
        isHandleRegistryInitialized = false
    }

    if isDynamicRegistryInitialized {
        let entries = DynamicHandleRegistry
        DynamicHandleRegistry.removeAll(keepingCapacity: false)
        for entry in entries {
            var path = entry.Path
            string.destroy(&path)
        }
        isDynamicRegistryInitialized = false
    }
}
