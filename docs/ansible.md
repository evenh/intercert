# Install the client with Ansible

This page gives a role skeleton that installs the intercert client on Linux (systemd) and on
Windows. It is not a Galaxy role. Copy it and change it for your environment.

The role does these steps:

1. Install the binary from a release archive.
2. Write the enrollment key from Ansible Vault, and the configuration of the client.
3. Enroll the machine. If a policy rule allows the enrollment key, the server approves the machine
   at once. Otherwise the command waits for an administrator.
4. Install and start the service. The client then gets the certificates and writes the outputs.

## Variables

```yaml
# defaults/main.yml
intercert_version: "1.0.0"
intercert_server: intercert.example.com
intercert_enrollment_key: "{{ vault_intercert_enrollment_key }}" # From `intercert admin key-create`.
intercert_certificates:
  - name: www.example.com
    outputs:
      - type: pem
        cert: /etc/nginx/tls/www.crt
        key: /etc/nginx/tls/www.key
        group: nginx
        mode: "0640"
    hooks:
      - command: ["systemctl", "reload", "nginx"]
    check: 127.0.0.1:443
```

Make the enrollment key and the rule that allows it in the web UI, or with
`intercert admin key-create` and `intercert admin rule-add`. Keep the key itself only in Vault.

## Configuration template

```yaml
# templates/config.yaml.j2
client:
  host: {{ intercert_server }}
  storage: {{ intercert_storage }}
  enrollment-key-file: {{ intercert_key_file }}
  metrics-addr: 127.0.0.1:6302
  certificates: {{ intercert_certificates | to_json }}
```

## Linux

The release also has a `.deb` package and an `.rpm` package with the same unit. To use them, see
[systemd.md](systemd.md). The tasks below install the binary from the archive.

```yaml
# tasks/linux.yml
- name: Set the paths
  ansible.builtin.set_fact:
    intercert_storage: /var/lib/intercert
    intercert_key_file: /etc/intercert/enroll.key

- name: Download the release
  ansible.builtin.get_url:
    url: "https://github.com/evenh/intercert/releases/download/v{{ intercert_version }}/intercert_Linux_x86_64.tar.gz"
    dest: /var/tmp/intercert.tar.gz
    # The release has a file with the checksums. Ansible reads the checksum of this file from it.
    checksum: "sha256:https://github.com/evenh/intercert/releases/download/v{{ intercert_version }}/checksums.txt"
    mode: "0600"

- name: Install the binary
  ansible.builtin.unarchive:
    src: /var/tmp/intercert.tar.gz
    dest: /usr/local/bin
    remote_src: true
    include: [intercert]
  notify: Restart intercert

- name: Make the directories
  ansible.builtin.file:
    path: "{{ item }}"
    state: directory
    mode: "0700"
  loop: [/etc/intercert, "{{ intercert_storage }}"]

- name: Write the enrollment key
  ansible.builtin.copy:
    content: "{{ intercert_enrollment_key }}"
    dest: "{{ intercert_key_file }}"
    mode: "0600"
  no_log: true

- name: Write the configuration
  ansible.builtin.template:
    src: config.yaml.j2
    dest: /etc/intercert/config.yaml
    mode: "0600"
  notify: Restart intercert

# If the machine has a valid identity, the command does nothing. If the machine stays pending,
# the task fails after the timeout. Approve the machine and run the play again.
- name: Enroll the machine
  ansible.builtin.command: intercert client enroll --config /etc/intercert/config.yaml
  timeout: 300
  changed_when: false

- name: Install the systemd unit
  ansible.builtin.copy:
    dest: /etc/systemd/system/intercert.service
    mode: "0644"
    content: |
      [Unit]
      Description=intercert client
      After=network-online.target
      Wants=network-online.target

      [Service]
      # The hooks reload other services, so the client runs as root.
      ExecStart=/usr/local/bin/intercert client --config /etc/intercert/config.yaml
      Restart=on-failure
      RestartSec=10s
      PrivateTmp=true

      [Install]
      WantedBy=multi-user.target
  notify: Restart intercert

- name: Start the service
  ansible.builtin.systemd_service:
    name: intercert
    enabled: true
    state: started
    daemon_reload: true
```

```yaml
# handlers/main.yml
- name: Restart intercert
  ansible.builtin.systemd_service:
    name: intercert
    state: restarted
    daemon_reload: true
  when: ansible_os_family != "Windows"

- name: Restart intercert on Windows
  ansible.windows.win_service:
    name: intercert
    state: restarted
  when: ansible_os_family == "Windows"
```

## Windows

```yaml
# tasks/windows.yml
- name: Set the paths
  ansible.builtin.set_fact:
    intercert_storage: 'C:\intercert\data'
    intercert_key_file: 'C:\intercert\enroll.key'

- name: Make the directory
  ansible.windows.win_file:
    path: 'C:\intercert'
    state: directory

# A new directory under C:\ gives read access to all users. The directory has the enrollment key,
# and the outputs can have private keys. The SIDs are SYSTEM and Administrators.
- name: Allow only SYSTEM and the Administrators
  ansible.windows.win_shell: >-
    icacls C:\intercert /inheritance:r
    /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  changed_when: false

# If another user made the directory first, that user is the owner and can change the access
# list. The client does not start with such an owner.
- name: Make the Administrators the owner
  ansible.windows.win_shell: icacls C:\intercert /setowner "*S-1-5-32-544" /T
  changed_when: false

- name: Download the release
  ansible.windows.win_get_url:
    url: "https://github.com/evenh/intercert/releases/download/v{{ intercert_version }}/intercert_Windows_x86_64.zip"
    dest: 'C:\intercert\intercert.zip'
    # The release has a file with the checksums. Ansible reads the checksum of this file from it.
    checksum_url: "https://github.com/evenh/intercert/releases/download/v{{ intercert_version }}/checksums.txt"
    checksum_algorithm: sha256

- name: Install the binary
  community.windows.win_unzip:
    src: 'C:\intercert\intercert.zip'
    dest: 'C:\intercert'
  notify: Restart intercert on Windows

- name: Write the enrollment key
  ansible.windows.win_copy:
    content: "{{ intercert_enrollment_key }}"
    dest: "{{ intercert_key_file }}"
  no_log: true

- name: Write the configuration
  ansible.windows.win_template:
    src: config.yaml.j2
    dest: 'C:\intercert\config.yaml'
  notify: Restart intercert on Windows

- name: Enroll the machine
  ansible.windows.win_command: 'C:\intercert\intercert.exe client enroll --config C:\intercert\config.yaml'
  timeout: 300
  changed_when: false

- name: Install and start the service
  ansible.windows.win_service:
    name: intercert
    path: 'C:\intercert\intercert.exe client --service --config C:\intercert\config.yaml'
    start_mode: auto
    state: started

- name: Restart the service after a failure
  ansible.windows.win_command: '{{ item }}'
  loop:
    - sc.exe failure intercert reset= 86400 actions= restart/60000/restart/60000/restart/300000
    - sc.exe failureflag intercert 1
  changed_when: false
```

The Windows service runs as LocalSystem. Remove the access of other users to `C:\intercert`,
because the directory has the private keys. On Windows, a hook can bind the certificate to IIS:
see [hooks/bind-iis.ps1](hooks/bind-iis.ps1).

## Order of the tasks

```yaml
# tasks/main.yml
- ansible.builtin.include_tasks: linux.yml
  when: ansible_os_family != "Windows"
- ansible.builtin.include_tasks: windows.yml
  when: ansible_os_family == "Windows"
```
