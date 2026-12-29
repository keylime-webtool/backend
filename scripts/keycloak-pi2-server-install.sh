#!/usr/bin/env bash
set -euo pipefail

KEYCLOAK_VERSION="26.2.5"
KEYCLOAK_BASE_DIR="/opt/keycloak"
KEYCLOAK_DOWNLOAD_URL="https://github.com/keycloak/keycloak/releases/download/${KEYCLOAK_VERSION}/keycloak-${KEYCLOAK_VERSION}.tar.gz"
KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-admin}"
KEYCLOAK_HOSTNAME="${KEYCLOAK_HOSTNAME:-}"
HTTP_PORT="8080"
JAVA_MIN_HEAP="256m"
JAVA_MAX_HEAP="700m"

readonly KEYCLOAK_VERSION KEYCLOAK_BASE_DIR KEYCLOAK_DOWNLOAD_URL
readonly HTTP_PORT JAVA_MIN_HEAP JAVA_MAX_HEAP

print_usage() {
    cat <<EOF
Usage: sudo ./keycloak-pi2-server-install.sh [options]

Options:
  --hostname HOSTNAME   Public hostname for Keycloak (e.g. pi.local or pi.yourdomain.com)
                        Defaults to http://<pi-ip>:8080
  --version VERSION     Keycloak version to install (default: ${KEYCLOAK_VERSION})
  --help                Show this help

Environment:
  KEYCLOAK_ADMIN_USER       Admin username (default: admin)
  KEYCLOAK_ADMIN_PASSWORD   Admin password (if not set, generated and saved to /opt/keycloak/ADMIN_CREDENTIALS.txt)

Example:
  sudo ./keycloak-pi2-server-install.sh --hostname pi.local
  sudo KEYCLOAK_ADMIN_PASSWORD='S3cure!' ./keycloak-pi2-server-install.sh
EOF
}

log_info() {
    echo "[INFO] $1"
}

log_error() {
    echo "[ERROR] $1" >&2
}

fail_if_not_armv7l_trixie() {
    local arch
    arch="$(uname -m)"
    if [[ "${arch}" != "armv7l" ]]; then
        log_error "Expected armv7l but found ${arch}. Script is tuned for Pi2 32-bit."
        exit 1
    fi
}

parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --hostname)
                KEYCLOAK_HOSTNAME="$2"
                shift 2
                ;;
            --version)
                KEYCLOAK_VERSION="$2"
                KEYCLOAK_DOWNLOAD_URL="https://github.com/keycloak/keycloak/releases/download/${KEYCLOAK_VERSION}/keycloak-${KEYCLOAK_VERSION}.tar.gz"
                shift 2
                ;;
            --help)
                print_usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                print_usage
                exit 1
                ;;
        esac
    done
}

require_root_privileges() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_error "Run as root: sudo ./keycloak-pi2-server-install.sh"
        exit 1
    fi
}

detect_primary_ip() {
    hostname -I | awk '{print $1}'
}

resolve_hostname_config() {
    if [[ -n "${KEYCLOAK_HOSTNAME}" ]]; then
        echo "${KEYCLOAK_HOSTNAME}"
        return
    fi
    local ip
    ip="$(detect_primary_ip)"
    echo "http://${ip}:${HTTP_PORT}"
}

install_system_dependencies() {
    log_info "Installing Java 21 and dependencies for Raspbian trixie"
    apt-get update
    apt-get install -y openjdk-21-jdk wget tar ca-certificates
}

verify_java_installation() {
    if ! command -v java >/dev/null 2>&1; then
        log_error "Java not found after install"
        exit 1
    fi
    java -version
}

create_keycloak_system_user() {
    if id keycloak >/dev/null 2>&1; then
        log_info "User 'keycloak' already exists, skipping creation"
        return
    fi
    log_info "Creating system user 'keycloak'"
    useradd -r -m -d "${KEYCLOAK_BASE_DIR}" -s /bin/false keycloak
}

download_and_extract_keycloak() {
    local archive_path="/tmp/keycloak-${KEYCLOAK_VERSION}.tar.gz"
    local extract_root="/opt/keycloak-${KEYCLOAK_VERSION}"

    if [[ -d "${extract_root}" ]]; then
        log_info "Keycloak ${KEYCLOAK_VERSION} already extracted at ${extract_root}"
    else
        log_info "Downloading Keycloak ${KEYCLOAK_VERSION}"
        wget -O "${archive_path}" "${KEYCLOAK_DOWNLOAD_URL}"
        log_info "Extracting to ${extract_root}"
        tar xzf "${archive_path}" -C /opt/
        rm -f "${archive_path}"
    fi

    chown -R keycloak:nogroup "${extract_root}"
    sudo -u keycloak ln -sfn "${extract_root}" "${KEYCLOAK_BASE_DIR}/current"
    chown -h keycloak:nogroup "${KEYCLOAK_BASE_DIR}/current"
}

ensure_base_directory_layout() {
    mkdir -p "${KEYCLOAK_BASE_DIR}"
    chown keycloak:nogroup "${KEYCLOAK_BASE_DIR}"
}

generate_admin_password_if_missing() {
    if [[ -n "${KEYCLOAK_ADMIN_PASSWORD:-}" ]]; then
        return
    fi
    local credentials_file="${KEYCLOAK_BASE_DIR}/ADMIN_CREDENTIALS.txt"
    if [[ -f "${credentials_file}" ]]; then
        log_info "Using existing admin password from ${credentials_file}"
        KEYCLOAK_ADMIN_PASSWORD="$(cat "${credentials_file}" | grep PASSWORD | cut -d'=' -f2 | tr -d ' ')"
        export KEYCLOAK_ADMIN_PASSWORD
        return
    fi
    log_info "Generating random admin password"
    KEYCLOAK_ADMIN_PASSWORD="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16)"
    export KEYCLOAK_ADMIN_PASSWORD
    echo "USERNAME=${KEYCLOAK_ADMIN_USER}" > "${credentials_file}"
    echo "PASSWORD=${KEYCLOAK_ADMIN_PASSWORD}" >> "${credentials_file}"
    chmod 600 "${credentials_file}"
    chown keycloak:nogroup "${credentials_file}"
    log_info "Admin credentials saved to ${credentials_file} (chmod 600)"
}

write_keycloak_configuration() {
    local hostname_url
    hostname_url="$(resolve_hostname_config)"
    local config_file="${KEYCLOAK_BASE_DIR}/current/conf/keycloak.conf"

    log_info "Writing configuration for hostname ${hostname_url}"

    cat > "${config_file}" <<EOF
hostname=${hostname_url}
http-enabled=true
http-port=${HTTP_PORT}
hostname-strict=false
proxy-headers=xforwarded

cache=local
health-enabled=true
metrics-enabled=true

# Pi 2 tuning: use file DB for dev. For production uncomment postgres below:
# db=postgres
# db-url=jdbc:postgresql://localhost:5432/keycloak
# db-username=keycloak
# db-password=change_me
EOF

    chown keycloak:nogroup "${config_file}"
    chmod 640 "${config_file}"
}

configure_jvm_heap_for_pi2() {
    local env_file="${KEYCLOAK_BASE_DIR}/current/conf/java-opts.conf"
    log_info "Configuring JVM heap ${JAVA_MIN_HEAP} -> ${JAVA_MAX_HEAP} for 1GB Pi"
    echo "JAVA_OPTS=-Xms${JAVA_MIN_HEAP} -Xmx${JAVA_MAX_HEAP} -XX:+UseG1GC -XX:+UseStringDeduplication" > "${env_file}"
    chown keycloak:nogroup "${env_file}"
}

build_keycloak_distribution() {
    log_info "Building Keycloak (first run takes ~2 min on Pi2)"
    sudo -u keycloak bash -c "export KC_BOOTSTRAP_ADMIN_USERNAME='${KEYCLOAK_ADMIN_USER}' && export KC_BOOTSTRAP_ADMIN_PASSWORD='${KEYCLOAK_ADMIN_PASSWORD}' && ${KEYCLOAK_BASE_DIR}/current/bin/kc.sh build"
}

create_systemd_service() {
    local service_file="/etc/systemd/system/keycloak.service"
    log_info "Creating systemd service at ${service_file}"

    cat > "${service_file}" <<EOF
[Unit]
Description=Keycloak Identity Server (Pi 2 server mode)
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=exec
User=keycloak
Group=nogroup
WorkingDirectory=${KEYCLOAK_BASE_DIR}/current
Environment=KC_BOOTSTRAP_ADMIN_USERNAME=${KEYCLOAK_ADMIN_USER}
Environment=KC_BOOTSTRAP_ADMIN_PASSWORD=${KEYCLOAK_ADMIN_PASSWORD}
Environment=JAVA_OPTS=-Xms${JAVA_MIN_HEAP} -Xmx${JAVA_MAX_HEAP} -XX:+UseG1GC -XX:+UseStringDeduplication
ExecStart=${KEYCLOAK_BASE_DIR}/current/bin/kc.sh start --optimized --http-enabled=true --hostname-strict=false
Restart=on-failure
RestartSec=10
LimitNOFILE=102400

[Install]
WantedBy=multi-user.target
EOF

    chmod 640 "${service_file}"
}

enable_and_start_service() {
    log_info "Enabling and starting keycloak.service"
    systemctl daemon-reload
    systemctl enable keycloak
    systemctl restart keycloak
}

print_final_status() {
    local ip
    ip="$(detect_primary_ip)"
    local hostname_url
    hostname_url="$(resolve_hostname_config)"

    echo ""
    echo "=============================================="
    echo " Keycloak installed successfully"
    echo "=============================================="
    echo " Version : ${KEYCLOAK_VERSION}"
    echo " URL     : http://${ip}:${HTTP_PORT}  (configured hostname: ${hostname_url})"
    echo " Admin   : ${KEYCLOAK_ADMIN_USER} / password in ${KEYCLOAK_BASE_DIR}/ADMIN_CREDENTIALS.txt"
    echo ""
    echo " Commands:"
    echo "   sudo systemctl status keycloak"
    echo "   sudo journalctl -u keycloak -f"
    echo "   sudo systemctl restart keycloak"
    echo ""
    echo " Next steps for server use:"
    echo "   1. Open http://${ip}:${HTTP_PORT} from your laptop"
    echo "   2. Add reverse proxy (nginx + Let's Encrypt) if exposing to internet"
    echo "   3. Change admin password after first login"
    echo "=============================================="
    systemctl --no-pager status keycloak | head -n 20 || true
}

main() {
    parse_arguments "$@"
    require_root_privileges
    fail_if_not_armv7l_trixie
    install_system_dependencies
    verify_java_installation
    ensure_base_directory_layout
    create_keycloak_system_user
    download_and_extract_keycloak
    generate_admin_password_if_missing
    write_keycloak_configuration
    configure_jvm_heap_for_pi2
    build_keycloak_distribution
    create_systemd_service
    enable_and_start_service
    print_final_status
}

main "$@"
