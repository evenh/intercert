# The client as a Windows service

The intercert client can run as a Windows service. The service starts at boot, gets the
certificates, writes them to the outputs and runs the hooks. This page gives the steps for
Windows Server 2016 and later, with IIS as the example. To install with Ansible, see
[ansible.md](ansible.md).

## What you need

- An administrator account and a PowerShell window that runs as administrator.
- The archive `intercert_Windows_x86_64.zip` from the release page.
- An enrollment key. An administrator makes it in the web UI (Keys) or with
  `intercert admin key-create`. A policy rule must allow the key. Otherwise an administrator
  must approve the machine.
- Outbound access to port 6300 of the intercert server.

## 1. Install the files

The service runs as LocalSystem, because it writes to the `LocalMachine` certificate store.
The directory has the enrollment key and the identity of the machine. Only SYSTEM and the
Administrators can have access to it.

```powershell
New-Item -ItemType Directory C:\intercert | Out-Null
Expand-Archive intercert_Windows_x86_64.zip -DestinationPath C:\intercert

# S-1-5-18 is SYSTEM. S-1-5-32-544 is the group Administrators.
icacls C:\intercert /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls C:\intercert /setowner "*S-1-5-32-544" /T
```

On Windows, the client sets a protected access list on its storage directory. It does not start
if another user owns the directory, because that user can change the access list.

## 2. Write the configuration

Use a path for the configuration and for the storage. The default storage is below the profile of
the user, and the profile of LocalSystem is not a good place.

```yaml
# C:\intercert\config.yaml
client:
  host: intercert.example.com
  storage: 'C:\intercert\data'
  enrollment-key-file: 'C:\intercert\enroll.key'
  metrics-addr: 127.0.0.1:6302
  certificates:
    - name: www.example.com
      outputs:
        - type: windows-store      # LocalMachine\My.
          store: My
      hooks:
        # Binds the certificate to the HTTPS binding of the IIS site (docs/hooks/bind-iis.ps1).
        - command: ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", 'C:\intercert\bind-iis.ps1']
      check: 127.0.0.1:443
```

For a program that needs a file, use `type: pkcs12` with a `path` and a `password_file`. Both types
can be in the same entry. See "Client outputs and hooks" in the README. Copy
[hooks/bind-iis.ps1](hooks/bind-iis.ps1) to `C:\intercert` and change the site name.

Write the enrollment key to the file, without a line break at the end:

```powershell
Set-Content -NoNewline -Path C:\intercert\enroll.key -Value '<the enrollment key>'
```

## 3. Enroll the machine

```powershell
C:\intercert\intercert.exe client enroll --config C:\intercert\config.yaml
```

If a rule allows the key, the machine is approved at once. Otherwise the command waits until an
administrator approves the machine in the web UI. The client keeps its identity in the storage
directory. After the enrollment, remove the key file if you do not need it again.

## 4. Make the service

```powershell
sc.exe create intercert binPath= "C:\intercert\intercert.exe client --service --config C:\intercert\config.yaml" start= delayed-auto obj= LocalSystem DisplayName= "intercert client"
sc.exe description intercert "Gets certificates from the intercert server"
# Start the service again after a failure: after 1 minute, 1 minute and 5 minutes.
sc.exe failure intercert reset= 86400 actions= restart/60000/restart/60000/restart/300000
# Also do this if the client stops with an error, for example if the server is down at boot.
sc.exe failureflag intercert 1
sc.exe start intercert
```

Each space after an equal sign is necessary: `sc.exe` reads `start=` and `delayed-auto` as two
arguments. The flag `--service` makes the client talk to the service control manager. Without
it, the service does not start (error 1053).

## 5. Make sure that it works

```powershell
Get-Service intercert                          # Status: Running
Get-Content C:\intercert\data\client.log -Tail 20
Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -like '*www.example.com*'
```

The page of the machine in the web UI shows each certificate as `current` when the check address
serves the new certificate. A service has no console, so the log goes to `client.log` in the
storage directory. Add `debug: true` at the top level of the configuration for more detail.

## The log file

The log file does not rotate. Use a scheduled task that keeps it small, for example each week:

```powershell
$log = 'C:\intercert\data\client.log'
if ((Get-Item $log).Length -gt 10MB) {
    Copy-Item $log "$log.old" -Force
    Clear-Content $log
}
```

## Update and remove

To update, stop the service, replace `intercert.exe`, and start the service. The identity and the
state stay in the storage directory.

```powershell
sc.exe stop intercert
Expand-Archive intercert_Windows_x86_64.zip -DestinationPath C:\intercert -Force
sc.exe start intercert
```

To remove the service, run `sc.exe stop intercert` and `sc.exe delete intercert`. The certificates
stay in the store. Remove them with `Remove-Item Cert:\LocalMachine\My\<thumbprint>`.

## Problems

| Problem | Cause and action |
|---|---|
| Error 1053, the service does not respond | The command line has no `--service`, or the path of the configuration is wrong. Run `sc.exe qc intercert` to see the command line. |
| The service stops at once | Read `client.log`. The usual cause is an owner of the storage directory that is not SYSTEM, the Administrators or the user of the client. Run the `icacls` commands of step 1 again. |
| The machine stays pending | An administrator must approve the machine, or a rule must allow the enrollment key. |
| A name has no certificate | The name waits for an administrator, or the policy denies it. See the page of the machine in the web UI. |
| The state is `outdated` | IIS serves another certificate. Run the hook by hand and read its output in `client.log`. |
| A hook fails | The log has the first 1024 bytes of the output of the hook. The client tries again after 1 second, with a delay that doubles up to 1 hour, until the hook succeeds. |
