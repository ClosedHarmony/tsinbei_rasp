# Third-party notices

## Duck Detector — catalog data (Apache-2.0)

The built-in app catalogs under `tsinbei_rasp/android/src/main/kotlin/com/tsinbei/rasp/core/catalog/`
(`AppCatalog.kt`, `RootManagerCatalog.kt`, `VirtualizationHostCatalog.kt`) and the
`<queries>` package list in `tsinbei_rasp/android/src/main/AndroidManifest.xml` are derived from
Duck Detector (https://github.com/eltavine/Duck-Detector-Refactoring): its
`DangerousAppsCatalog`, `RootManagerCatalog`, `VirtualizationHostAppsCatalog` and the
detection designs documented in the features' `EVIDENCE.md` files.

Copyright 2026 Duck Apps Contributor

Licensed under the Apache License, Version 2.0 (the "License"); you may not use the
catalog data except in compliance with the License. You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the
License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
either express or implied. See the License for the specific language governing permissions and
limitations under the License.

Only the catalog data (package names, categories, certificate fingerprints, file paths) was
taken; the Kotlin implementations in this SDK are original.

## freeRASP — Dart layer (MIT)

`tsinbei_rasp/lib/` is a fork of the MIT-licensed Dart layer of talsec/Free-RASP-Flutter
(see `tsinbei_rasp/LICENSE`).
