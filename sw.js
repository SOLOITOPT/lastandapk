/**
 * Copyright 2018 Google Inc. All Rights Reserved.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// If the loader is already loaded, just stop.
if (!self.define) {
  let registry = {};

  // Used for `eval` and `importScripts` where we can't get script URL by other means.
  // In both cases, it's safe to use a global var because those functions are synchronous.
  let nextDefineUri;

  const singleRequire = (uri, parentUri) => {
    uri = new URL(uri + ".js", parentUri).href;
    return registry[uri] || (
      
        new Promise(resolve => {
          if ("document" in self) {
            const script = document.createElement("script");
            script.src = uri;
            script.onload = resolve;
            document.head.appendChild(script);
          } else {
            nextDefineUri = uri;
            importScripts(uri);
            resolve();
          }
        })
      
      .then(() => {
        let promise = registry[uri];
        if (!promise) {
          throw new Error(`Module ${uri} didn’t register its module`);
        }
        return promise;
      })
    );
  };

  self.define = (depsNames, factory) => {
    const uri = nextDefineUri || ("document" in self ? document.currentScript.src : "") || location.href;
    if (registry[uri]) {
      // Module is already loading or loaded.
      return;
    }
    let exports = {};
    const require = depUri => singleRequire(depUri, uri);
    const specialDeps = {
      module: { uri },
      exports,
      require
    };
    registry[uri] = Promise.all(depsNames.map(
      depName => specialDeps[depName] || require(depName)
    )).then(deps => {
      factory(...deps);
      return exports;
    });
  };
}
define(['./workbox-afac4cd2'], (function (workbox) { 'use strict';

  self.skipWaiting();
  workbox.clientsClaim();
  /**
   * The precacheAndRoute() method efficiently caches and responds to
   * requests for URLs in the manifest.
   * See https://goo.gl/S9QRab
   */
  workbox.precacheAndRoute([{
    "url": "pwa-maskable-512x512.png",
    "revision": "1986457726f23d74726789e920294010"
  }, {
    "url": "pwa-512x512.png",
    "revision": "8d5516015aea2c263026ac1aa40d9a66"
  }, {
    "url": "pwa-192x192.png",
    "revision": "e7ba888c4ac65763771b6ef9332ac012"
  }, {
    "url": "index.html",
    "revision": "9db47f868a18ac7e794bb3e452c12020"
  }, {
    "url": "favicon.png",
    "revision": "d58e926b85d1aa0b4993ffd75481b66c"
  }, {
    "url": "icon.svg",
    "revision": "2399aac15c8dc42b6e2a565624626b13"
  }, {
    "url": "apple-touch-icon.png",
    "revision": "66d6cb69050b0a74c7b897836c4b1a6a"
  }, {
    "url": "LOGO_OPTISERVE_NEW.jpg",
    "revision": "54778ad08ce07e1b8d999800270c83c0"
  }, {
    "url": "assets/workbox-window.prod.es5-Bd17z0YL.js",
    "revision": null
  }, {
    "url": "assets/index-C-EgqThY.css",
    "revision": null
  }, {
    "url": "assets/index-ktmmrK5D-v12.js",
    "revision": "b3d9fd4f5049c12f997a255fff26cce8"
  }, {
    "url": "LOGO_OPTISERVE_NEW.jpg",
    "revision": "54778ad08ce07e1b8d999800270c83c0"
  }, {
    "url": "apple-touch-icon.png",
    "revision": "66d6cb69050b0a74c7b897836c4b1a6a"
  }, {
    "url": "icon.svg",
    "revision": "2399aac15c8dc42b6e2a565624626b13"
  }, {
    "url": "pwa-192x192.png",
    "revision": "e7ba888c4ac65763771b6ef9332ac012"
  }, {
    "url": "pwa-512x512.png",
    "revision": "8d5516015aea2c263026ac1aa40d9a66"
  }, {
    "url": "pwa-maskable-512x512.png",
    "revision": "1986457726f23d74726789e920294010"
  }, {
    "url": "manifest.webmanifest",
    "revision": "07a58485ecda2161df4083477619f760"
  }], {});
  workbox.cleanupOutdatedCaches();
  workbox.registerRoute(new workbox.NavigationRoute(workbox.createHandlerBoundToURL("index.html"), {
    denylist: [/^\/api\//, /\.apk$/i]
  }));
  workbox.registerRoute(/^https:\/\/fonts\.googleapis\.com\/.*/i, new workbox.CacheFirst({
    "cacheName": "google-fonts-cache",
    plugins: [new workbox.ExpirationPlugin({
      maxEntries: 10,
      maxAgeSeconds: 31536000
    }), new workbox.CacheableResponsePlugin({
      statuses: [0, 200]
    })]
  }), 'GET');
  workbox.registerRoute(/^https:\/\/fonts\.gstatic\.com\/.*/i, new workbox.CacheFirst({
    "cacheName": "gstatic-fonts-cache",
    plugins: [new workbox.ExpirationPlugin({
      maxEntries: 10,
      maxAgeSeconds: 31536000
    }), new workbox.CacheableResponsePlugin({
      statuses: [0, 200]
    })]
  }), 'GET');

}));
