// Gradle Init Script used ONLY in GitHub Actions when build_type=unsigned is requested.
// Clears signingConfig for release builds so an unsigned APK can be emitted for
// later personal release signing WITHOUT modifying the project's app/build.gradle.kts.

gradle.projectsEvaluated {
    allprojects {
        plugins.withId("com.android.application") {
            val androidExt = extensions.findByName("android") ?: return@withId
            try {
                val getBuildTypes = androidExt.javaClass.getMethod("getBuildTypes")
                val buildTypes = getBuildTypes.invoke(androidExt) as? Iterable<*> ?: return@withId
                for (bt in buildTypes) {
                    if (bt == null) continue
                    val getName = bt.javaClass.getMethod("getName")
                    if (getName.invoke(bt) == "release") {
                        val methods = bt.javaClass.methods.filter {
                            it.name == "setSigningConfig" && it.parameterCount == 1
                        }
                        methods.firstOrNull()?.invoke(bt, null)
                        println("Mr TK CI Init: Cleared signingConfig for :${path}:release to emit unsigned APK.")
                    }
                }
            } catch (e: Exception) {
                println("Mr TK CI Init: Notice - could not clear signingConfig automatically (${e.message}).")
            }
        }
    }
}
