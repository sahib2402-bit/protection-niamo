// Gradle Init Script used ONLY in GitHub Actions when build_type=unsigned is requested.
// Uses AGP AndroidComponentsExtension.finalizeDsl (runs BEFORE task configuration)
// so :app:packageRelease produces a genuinely unsigned APK without modifying
// app/build.gradle.kts.

import org.gradle.api.Action

gradle.beforeProject { proj ->
    proj.pluginManager.withPlugin("com.android.application") {
        val components = proj.extensions.findByName("androidComponents") ?: return@withPlugin
        try {
            val method = components.javaClass.getMethod("finalizeDsl", Action::class.java)
            method.invoke(components, Action<Any> { dsl ->
                try {
                    val buildTypes = dsl.javaClass.getMethod("getBuildTypes").invoke(dsl) as? Iterable<*>
                        ?: return@Action
                    for (bt in buildTypes) {
                        if (bt == null) continue
                        if (bt.javaClass.getMethod("getName").invoke(bt) == "release") {
                            bt.javaClass.methods
                                .firstOrNull { it.name == "setSigningConfig" && it.parameterCount == 1 }
                                ?.invoke(bt, null)
                            println("Mr TK CI Init: finalizeDsl cleared signingConfig for ${proj.path}:release")
                        }
                    }
                } catch (e: Exception) {
                    println("Mr TK CI Init: could not clear release signingConfig (${e.message})")
                }
            })
        } catch (e: Exception) {
            println("Mr TK CI Init: finalizeDsl hook unavailable (${e.message})")
        }
    }
}
