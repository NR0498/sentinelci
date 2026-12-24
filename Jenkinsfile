pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }

    parameters {
        choice(
            name: 'DEPENDENCY_PROFILE',
            choices: ['safe', 'vulnerable'],
            description: 'Use safe for PASS screenshots or vulnerable for FAIL screenshots.'
        )
        string(
            name: 'IMAGE_TAG',
            defaultValue: 'v1',
            description: 'Docker tag (alphanumeric, ., _, -; max 64 chars).'
        )
        booleanParam(
            name: 'AUTO_DEPLOY',
            defaultValue: true,
            description: 'Start the multi-container demo stack after a successful safe run.'
        )
    }

    environment {
        APP_IMAGE_NAME = 'sentinelci-app'
        PROXY_IMAGE_NAME = 'sentinelci-proxy'
        VENV_DIR = '.venv-jenkins'
    }

    stages {
        stage('Stage 1 - Checkout Source') {
            steps {
                echo 'Checking out SentinelCI source code'
                checkout scm
            }
        }

        stage('Stage 2 - Validate And Select Demo Profile') {
            steps {
                script {
                    def profile = (params.DEPENDENCY_PROFILE ?: '').trim()
                    if (!(profile in ['safe', 'vulnerable'])) {
                        error("Invalid DEPENDENCY_PROFILE: ${profile}")
                    }

                    def tag = (params.IMAGE_TAG ?: '').trim()
                    if (!(tag ==~ /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/)) {
                        error("Invalid IMAGE_TAG '${tag}'. Must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\$")
                    }

                    env.VALIDATED_PROFILE = profile
                    env.VALIDATED_IMAGE_TAG = tag
                    env.LINT_STATUS = 'failed'
                    env.TEST_STATUS = 'failed'

                    if (profile == 'vulnerable') {
                        env.REQUIREMENTS_FILE = 'requirements/vulnerable.txt'
                        env.DOCKER_REQUIREMENTS_FILE = 'vulnerable.txt'
                        env.REPORT_LABEL = 'DEMO FAILURE'
                    } else {
                        env.REQUIREMENTS_FILE = 'requirements/base.txt'
                        env.DOCKER_REQUIREMENTS_FILE = 'base.txt'
                        env.REPORT_LABEL = 'DEMO SUCCESS'
                    }

                    env.SHORT_SHA = isUnix()
                        ? sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                        : bat(script: '@for /f %%i in (\'git rev-parse --short=7 HEAD\') do @echo %%i', returnStdout: true).trim()
                }
                echo "Selected dependency profile: ${env.VALIDATED_PROFILE}"
                echo "Docker image tags: ${env.VALIDATED_IMAGE_TAG}, latest, sha-${env.SHORT_SHA}"
            }
        }

        stage('Stage 3 - Install Dependencies') {
            steps {
                echo 'Creating Python virtual environment and installing tools'
                script {
                    if (isUnix()) {
                        sh '''
                            set -eu
                            rm -rf "${VENV_DIR}"
                            python3 -m venv "${VENV_DIR}"
                            . "${VENV_DIR}/bin/activate"
                            python -m pip install --upgrade pip setuptools wheel
                            python -m pip install -r requirements/dev.txt
                            if [ "${VALIDATED_PROFILE}" = "vulnerable" ]; then
                                python -m pip install -r requirements/vulnerable.txt
                            fi
                        '''
                    } else {
                        bat '''
                            if exist "%VENV_DIR%" rmdir /s /q "%VENV_DIR%"
                            py -3 -m venv "%VENV_DIR%"
                            call "%VENV_DIR%\\Scripts\\activate"
                            python -m pip install --upgrade pip setuptools wheel
                            python -m pip install -r requirements\\dev.txt
                            if "%VALIDATED_PROFILE%"=="vulnerable" python -m pip install -r requirements\\vulnerable.txt
                        '''
                    }
                }
            }
        }

        stage('Stage 4 - Lint Application') {
            steps {
                echo 'Running flake8 checks'
                script {
                    if (isUnix()) {
                        sh '''
                            . "${VENV_DIR}/bin/activate"
                            python -m flake8 --jobs=1 app sentinelci_core report.py scripts/verify_localstack.py scripts/build_pipeline_result.py scripts/discord_notify.py
                        '''
                    } else {
                        bat '''
                            call "%VENV_DIR%\\Scripts\\activate"
                            python -m flake8 --jobs=1 app sentinelci_core report.py scripts/verify_localstack.py scripts/build_pipeline_result.py scripts/discord_notify.py
                        '''
                    }
                    env.LINT_STATUS = 'passed'
                }
            }
        }

        stage('Stage 5 - Run Test Suite') {
            steps {
                echo 'Executing pytest with coverage reporting'
                script {
                    if (isUnix()) {
                        sh '''
                            . "${VENV_DIR}/bin/activate"
                            python -m pytest --cov=app --cov=sentinelci_core --cov-report=term-missing --cov-report=xml app
                        '''
                    } else {
                        bat '''
                            call "%VENV_DIR%\\Scripts\\activate"
                            python -m pytest --cov=app --cov=sentinelci_core --cov-report=term-missing --cov-report=xml app
                        '''
                    }
                    env.TEST_STATUS = 'passed'
                }
            }
        }

        stage('Stage 6 - Audit Dependencies') {
            steps {
                echo 'Auditing Python dependencies with pip-audit'
                script {
                    if (isUnix()) {
                        sh '''
                            . "${VENV_DIR}/bin/activate"
                            python -m pip_audit -r "${REQUIREMENTS_FILE}" --format json --output pip-audit-report.json || true
                            test -s pip-audit-report.json
                        '''
                    } else {
                        bat '''
                            call "%VENV_DIR%\\Scripts\\activate"
                            python -m pip_audit -r "%REQUIREMENTS_FILE%" --format json --output pip-audit-report.json
                            if not exist pip-audit-report.json exit /b 1
                            exit /b 0
                        '''
                    }
                }
            }
        }

        stage('Stage 7 - Build Application Image') {
            steps {
                echo 'Building SentinelCI application image'
                script {
                    if (isUnix()) {
                        sh '''
                            docker build \
                              --build-arg REQUIREMENTS_FILE="${DOCKER_REQUIREMENTS_FILE}" \
                              -t "${APP_IMAGE_NAME}:${VALIDATED_IMAGE_TAG}" \
                              -t "${APP_IMAGE_NAME}:latest" \
                              -t "${APP_IMAGE_NAME}:sha-${SHORT_SHA}" \
                              .
                        '''
                    } else {
                        bat '''
                            docker build --build-arg REQUIREMENTS_FILE=%DOCKER_REQUIREMENTS_FILE% -t %APP_IMAGE_NAME%:%VALIDATED_IMAGE_TAG% -t %APP_IMAGE_NAME%:latest -t %APP_IMAGE_NAME%:sha-%SHORT_SHA% .
                        '''
                    }
                }
            }
        }

        stage('Stage 8 - Build Proxy Image') {
            steps {
                echo 'Building SentinelCI reverse-proxy image'
                script {
                    if (isUnix()) {
                        sh '''
                            docker build \
                              -f Dockerfile.proxy \
                              -t "${PROXY_IMAGE_NAME}:${VALIDATED_IMAGE_TAG}" \
                              -t "${PROXY_IMAGE_NAME}:latest" \
                              -t "${PROXY_IMAGE_NAME}:sha-${SHORT_SHA}" \
                              .
                            docker image ls | grep sentinelci
                        '''
                    } else {
                        bat '''
                            docker build -f Dockerfile.proxy -t %PROXY_IMAGE_NAME%:%VALIDATED_IMAGE_TAG% -t %PROXY_IMAGE_NAME%:latest -t %PROXY_IMAGE_NAME%:sha-%SHORT_SHA% .
                            docker image ls
                        '''
                    }
                }
            }
        }

        stage('Stage 9 - Run Trivy Scan (OS + Libraries, Single Pass)') {
            steps {
                echo 'Scanning application image with Trivy (JSON)'
                script {
                    if (isUnix()) {
                        sh '''
                            trivy image --format json --vuln-type os,library --severity CRITICAL,HIGH,MEDIUM,LOW -o trivy-report.json "${APP_IMAGE_NAME}:${VALIDATED_IMAGE_TAG}"
                        '''
                    } else {
                        bat '''
                            trivy image --format json --vuln-type os,library --severity CRITICAL,HIGH,MEDIUM,LOW -o trivy-report.json %APP_IMAGE_NAME%:%VALIDATED_IMAGE_TAG%
                        '''
                    }
                }
            }
        }

        stage('Stage 10 - Normalize Evidence & Enforce Fail-Closed Gate') {
            steps {
                echo 'Generating unified SentinelCI reports and enforcing fail-closed gate'
                script {
                    if (isUnix()) {
                        sh '''
                            . "${VENV_DIR}/bin/activate"
                            python report.py --input trivy-report.json --output final-report.txt --label "${REPORT_LABEL}"
                            python scripts/build_pipeline_result.py \
                              --trivy trivy-report.json \
                              --pip-audit pip-audit-report.json \
                              --coverage coverage.xml \
                              --output sentinelci-result.json \
                              --summary sentinelci-summary.md \
                              --sarif trivy-results.sarif \
                              --table trivy-report.txt
                            cat trivy-report.txt
                            python -c "import json; r=json.load(open('sentinelci-result.json')); assert r['security']['gate']['passed'], r['security']['gate']['reasons']"
                        '''
                    } else {
                        bat '''
                            call "%VENV_DIR%\\Scripts\\activate"
                            python report.py --input trivy-report.json --output final-report.txt --label "%REPORT_LABEL%"
                            python scripts/build_pipeline_result.py --trivy trivy-report.json --pip-audit pip-audit-report.json --coverage coverage.xml --output sentinelci-result.json --summary sentinelci-summary.md --sarif trivy-results.sarif --table trivy-report.txt
                            type trivy-report.txt
                            python -c "import json; r=json.load(open('sentinelci-result.json')); assert r['security']['gate']['passed'], r['security']['gate']['reasons']"
                        '''
                    }
                }
            }
        }

        stage('Stage 11 - Auto Deploy Demo Stack') {
            when {
                allOf {
                    expression { params.AUTO_DEPLOY }
                    expression { env.VALIDATED_PROFILE == 'safe' }
                }
            }
            steps {
                echo 'Starting and verifying the multi-container demo stack'
                script {
                    if (isUnix()) {
                        sh '''
                            docker compose -f docker-compose.demo.yml up -d --wait
                            docker compose -f docker-compose.demo.yml ps
                            . "${VENV_DIR}/bin/activate"
                            python scripts/verify_localstack.py final-report.txt
                        '''
                    } else {
                        bat '''
                            docker compose -f docker-compose.demo.yml up -d --wait
                            docker compose -f docker-compose.demo.yml ps
                            call "%VENV_DIR%\\Scripts\\activate"
                            python scripts/verify_localstack.py final-report.txt
                        '''
                    }
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'final-report.txt,trivy-report.txt,trivy-report.json,trivy-results.sarif,pip-audit-report.json,coverage.xml,sentinelci-result.json,sentinelci-summary.md', allowEmptyArchive: true
        }
    }
}
