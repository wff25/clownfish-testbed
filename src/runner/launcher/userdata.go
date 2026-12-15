package main

const userDataScript = `#!/bin/bash
set -euxo pipefail

DOCKER_IMAGE="%s"
CONTAINER_NAME="%s"
SERVICE_NAME="%s"

############################
# system
############################
export DEBIAN_FRONTEND=noninteractive

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y
  apt-get install -y \
    ca-certificates \
    curl \
    gnupg \
    lsb-release
elif command -v yum >/dev/null 2>&1; then
  yum update -y
  yum install -y \
    ca-certificates \
    curl
fi

############################
# docker
############################
if ! command -v docker >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sh
  else
    amazon-linux-extras install docker -y
  fi
fi

systemctl enable docker
systemctl start docker

############################
# environment variables
############################
cat <<EOF >/etc/${SERVICE_NAME}.env
NODE_MODE=remote
CTRL_PORT=%s
EOF

############################
# service script
############################
cat <<'EOF' >/usr/local/bin/${SERVICE_NAME}.sh
#!/bin/bash
set -e

DOCKER_IMAGE="%[1]s"
CONTAINER_NAME="%[2]s"
SERVICE_NAME="%[3]s"

docker pull ${DOCKER_IMAGE}

exec docker run \
  --rm \
  --name ${CONTAINER_NAME} \
  --network host \
  --env-file /etc/${SERVICE_NAME}.env \
  ${DOCKER_IMAGE}
EOF

chmod +x /usr/local/bin/${SERVICE_NAME}.sh

############################
# systemd service file
############################
cat <<EOF >/etc/systemd/system/${SERVICE_NAME}.service
[Unit]
Description=CLOWNFISH Node Service
After=docker.service
Requires=docker.service

[Service]
Restart=on-failure
RestartSec=5
EnvironmentFile=/etc/${SERVICE_NAME}.env
ExecStart=/usr/local/bin/${SERVICE_NAME}.sh
ExecStop=/usr/bin/docker stop ${CONTAINER_NAME}

[Install]
WantedBy=multi-user.target
EOF

############################
# start service
############################
systemctl daemon-reload
systemctl enable ${SERVICE_NAME}
systemctl restart ${SERVICE_NAME}

echo "User-data completed successfully"`
