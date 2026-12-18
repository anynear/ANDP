package app.anynear.andp

import dev.whyoleg.cryptography.CryptographyProvider

// WebCrypto: Ed25519 in current browsers and Node.js.
internal actual val cryptoProvider: CryptographyProvider = CryptographyProvider.Default

// Whatever fetch or the body stream throws that is no Exception is a request that did not get through.
internal actual fun engineFailure(e: Throwable): kotlinx.io.IOException? =
    if (e is Exception) null else kotlinx.io.IOException(e.message ?: "request failed", e)
