package org.thecoin.engine

import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

class CoinEngineModule : Module() {
    companion object {
        init { System.loadLibrary("coin_mobile") }
    }

    private external fun dispatch(request: String): String?

    override fun definition() = ModuleDefinition {
        Name("CoinEngine")
        AsyncFunction("call") { request: String ->
            dispatch(request) ?: throw IllegalStateException("CoinEngine native dispatch returned null")
        }
    }
}
