# The client as a Windows service

The intercert client can run as a Windows service. The service starts at boot, gets the
certificates, writes them to the outputs and runs the hooks. This page gives the steps for
Windows Server 2016 and later, with IIS as the example. To install with Ansible, see
[ansible.md](ansible.md).

## Install with the MSI

The MSI installs the client and makes the service. The service enrolls the machine. Download
`intercert-client.msi` from the release page. Run this command in a PowerShell window that runs
as administrator:

```powershell
msiexec /i intercert-client.msi /qn SERVER=intercert.example.com:6300 ENROLLMENT_KEY_FILE=C:\temp\key.txt
```

| Property | Meaning |
|---|---|
| `SERVER` | Required on a first install. The address of the intercert server as `host:port`, for example `intercert.example.com:6300`. The MSI writes the configuration. |
| `ENROLLMENT_KEY_FILE` | The path of the file with the enrollment key. The MSI puts this path in the configuration. The client reads the file only to enroll. If the file does not exist, the client enrolls without a key. |
| `SERVER_CA_FILE` | The path of a PEM file with the CA certificates for the server certificate. Use it if the server has a certificate from a private CA. The MSI writes it as `server-ca-file`. |

No property has the enrollment key. Thus the installer log (`msiexec /l*v install.log`) never
has it. Remove the key file after the enrollment if you do not need it again. For SCCM, Intune
or GPO, put the file on the machine first, then run the command. Set the access list of the file
so that only SYSTEM and the Administrators can read it.

What the MSI does:

- It puts `intercert.exe` in `C:\Program Files\intercert`.
- It makes the service `intercert` (LocalSystem, automatic start) and starts it if a
  configuration exists. The service starts again after a failure, also if the client stops with an
  error.
- It makes `C:\ProgramData\intercert` with a protected access list. Only SYSTEM and the
  Administrators have access, as in step 1 of the manual install. The access list applies before
  the MSI writes a file.
- It writes `C:\ProgramData\intercert\config.yaml`. The storage is
  `C:\ProgramData\intercert\data`. It does not overwrite a configuration that an administrator
  made. It replaces a file that another user made, because that user can change it.

The install does not enroll the machine and does not wait for an approval. The service enrolls
the machine when it starts. If a rule allows the key, the machine is approved at once. Otherwise
the service waits until an administrator approves the machine. The install is complete at once in
both cases.

To see the state, read `C:\ProgramData\intercert\data\client.log` and make sure that
`Get-Service intercert` shows `Running`. On the server side, an administrator can run
`intercert admin machines` or open the page Machines in the web UI. The machine is `pending` until
it is approved.

If the service stops at once after the install, read `C:\ProgramData\intercert\data\client.log`. For example, `SERVER` can have no port.

The configuration has no certificates after the install. The client then keeps its identity and its
renewal stream, and logs that it has no certificates to deliver. Add the certificates to
`config.yaml` (see step 2 below), then run `Restart-Service intercert`.

To upgrade, run `msiexec /i` with the new MSI. The upgrade keeps the configuration and the
identity, and it starts the service again. To uninstall, run `msiexec /x intercert-client.msi /qn`.
The uninstall removes the program and the service. It keeps `C:\ProgramData\intercert` with the
configuration, the machine key and the certificates. To remove them, delete the directory. The
certificates in the Windows store stay. See "Update and remove" below.

The steps below show the manual install. Use them if you cannot use the MSI.

## What you need for the manual install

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
  server: intercert.example.com:6300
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

The service enrolls the machine at the first start (step 4). If a rule allows the key, the machine
is approved at once. Otherwise the service waits until an administrator approves the machine in
the web UI. The client log shows the state. The client keeps its identity in the storage
directory. After the enrollment, remove the key file if you do not need it again.

## 4. Make the service

```powershell
sc.exe create intercert binPath= "C:\intercert\intercert.exe client --service --config C:\intercert\config.yaml" start= delayed-auto obj= LocalSystem DisplayName= "intercert client"
sc.exe description intercert "Gets certificates from the intercert server"
# Start the service again after a failure: after 1 minute, 1 minute and 5 minutes.
sc.exe failure intercert reset= 86400 actions= restart/60000/restart/60000/restart/300000
# Also do this if the client stops with an error.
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
