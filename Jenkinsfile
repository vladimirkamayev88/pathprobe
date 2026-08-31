// Пайплайн для Jenkins. Повторяет то же, что и GitHub Actions в
// .github/workflows/ci.yml, потому что репозиторий публичный и собирается на
// Actions, а в закрытом контуре тот же контракт должен воспроизводиться без
// доступа к GitHub.
//
// Агент не требует установленного Go: каждая стадия берёт свой образ. От
// хоста нужен только Docker.

pipeline {
    agent any

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '20', artifactNumToKeepStr: '5'))
        timeout(time: 20, unit: 'MINUTES')
        disableConcurrentBuilds()
    }

    environment {
        CGO_ENABLED = '0'
        // Кеш модулей внутри workspace: у Go в контейнере нет своего HOME,
        // а без явного пути он попробует писать в /.cache и упадёт.
        GOPATH = "${WORKSPACE}/.gopath"
        GOCACHE = "${WORKSPACE}/.gocache"
        IMAGE = 'ghcr.io/vladimirkamayev88/pathprobe'
    }

    stages {
        stage('Проверки Go') {
            agent {
                docker {
                    image 'golang:1.22'
                    reuseNode true
                }
            }
            steps {
                sh '''
                    set -eu
                    unformatted=$(gofmt -l .)
                    if [ -n "$unformatted" ]; then
                        echo "не отформатировано:"; echo "$unformatted"; exit 1
                    fi
                    go vet ./...
                    go test -race ./...
                    make build
                '''
            }
        }

        stage('Утверждения README') {
            agent {
                docker {
                    image 'golang:1.22'
                    reuseNode true
                }
            }
            steps {
                sh '''
                    set -eu

                    # Отсутствие внешних зависимостей это утверждение, которое
                    # делает README. Проверяет машина, а не рецензент.
                    if grep -q '^require' go.mod; then
                        echo "в go.mod появился блок require"; exit 1
                    fi
                    if [ -f go.sum ]; then
                        echo "появился go.sum"; exit 1
                    fi

                    # docs/CODES.md генерируется из реестра кодов. Расхождение
                    # означает, что документация врёт про вывод бинаря.
                    ./bin/pathprobe codes --format md > /tmp/CODES.md
                    diff -u docs/CODES.md /tmp/CODES.md
                '''
            }
        }

        stage('Чарты и образ') {
            parallel {
                stage('helm lint') {
                    agent {
                        docker {
                            image 'alpine/helm:3.16.2'
                            args '--entrypoint='
                            reuseNode true
                        }
                    }
                    steps {
                        sh '''
                            set -eu
                            for chart in deploy/helm/*/; do
                                helm lint "$chart" \
                                    --set token.value=ci-placeholder-token
                                helm template ci "$chart" \
                                    --set token.value=ci-placeholder-token > /dev/null
                            done
                        '''
                    }
                }

                stage('docker build') {
                    steps {
                        sh '''
                            set -eu
                            docker build \
                                --build-arg VERSION="${GIT_COMMIT:-dev}" \
                                --build-arg COMMIT="${GIT_COMMIT:-none}" \
                                --build-arg DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
                                -t "${IMAGE}:${BUILD_NUMBER}" .
                        '''
                    }
                }
            }
        }

        stage('Артефакты') {
            agent {
                docker {
                    image 'golang:1.22'
                    reuseNode true
                }
            }
            steps {
                sh 'make dist'
                // Чексуммы едут рядом с бинарями: артефакт, который нельзя
                // сверить, придётся принимать на веру.
                archiveArtifacts artifacts: 'dist/pathprobe_linux_*, dist/SHA256SUMS',
                                 fingerprint: true
            }
        }
    }

    post {
        always {
            // Кеш Go принадлежит root внутри контейнера, обычная очистка
            // workspace об него спотыкается.
            sh 'chmod -R u+w "${GOPATH}" "${GOCACHE}" 2>/dev/null || true'
            cleanWs()
        }
    }
}
