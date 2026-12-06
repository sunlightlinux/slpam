// Build and unit tests on Sunlight itself, run by the Jenkins Organization
// Folder of sunlightlinux on every branch and pull request of this
// repository that carries this file.
//
// Why this exists next to .github/workflows/tests.yml: every job there
// runs on Ubuntu, and Sunlight is the system pam_slinit.so logs users
// into. This is the gcc leg of its build job on a Sunlight build machine,
// against the distribution's own PAM, libdbus and C library. clang, the
// static analysers and the end-to-end tiers stay in tests.yml.
//
// The agent needs the packages gcc, make, pkg-config, pam-devel,
// dbus-devel and libsanitizer-devel.

// Tells ntfy how a run ended. The topic is the secret, so the whole URL
// (https://ntfy.sh/<topic>) is the Jenkins credential "ntfy-url", a secret
// text. Without the credential, or when the message cannot be sent, the
// log says so and the result of the run stays what it was.
def ntfy(String what, String priority, String tags) {
    try {
        withCredentials([string(credentialsId: 'ntfy-url', variable: 'NTFY_URL')]) {
            withEnv(["NTFY_WHAT=${what}", "NTFY_PRIORITY=${priority}", "NTFY_TAGS=${tags}"]) {
                sh '''
                    curl -fsS -m 15 -o /dev/null \
                        -H "Title: $JOB_NAME #$BUILD_NUMBER $NTFY_WHAT" \
                        -H "Priority: $NTFY_PRIORITY" -H "Tags: $NTFY_TAGS" \
                        -H "Click: $BUILD_URL" \
                        -d "$BUILD_URL" "$NTFY_URL"
                '''
            }
        }
    } catch (err) {
        echo "ntfy: not sent (${err})"
    }
}

pipeline {
    // Either build machine: nothing here touches the slpkgs trees.
    agent { label 'sunlight || sunlight2' }

    options {
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '50'))
    }

    stages {
        stage('Toolchain') {
            steps {
                sh '''
                    gcc --version | head -n 1
                    pkg-config --modversion dbus-1
                    pkg-config --variable=system_bus_default_address dbus-1
                    uname -r
                '''
            }
        }

        stage('Build with warnings as errors') {
            steps {
                // -B: the workspace is kept between runs.
                sh 'make -B CFLAGS="-O2 -g -Wall -Wextra -Wformat=2 -Wshadow -Wstrict-prototypes -Werror"'
            }
        }

        stage('Check the built object') {
            steps {
                sh 'make check'
            }
        }

        stage('Unit tests') {
            steps {
                sh 'make test'
            }
        }

        stage('slpam-audit against its fixtures') {
            steps {
                sh 'make test-audit'
            }
        }

        stage('Unit tests under ASan and UBSan') {
            steps {
                sh 'make test-san'
            }
        }

        stage('libslinit-login') {
            steps {
                sh 'make check-lib && make test-lib'
            }
        }
    }

    // A message when a run fails, and one when the next good run follows it.
    post {
        failure {
            script { ntfy('failed', 'high', 'x') }
        }
        fixed {
            script { ntfy('is fixed', 'default', 'white_check_mark') }
        }
    }
}
