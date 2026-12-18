# Discord System Helper Local Privilege Escalation

The Discord System Helper, used for being able to use Discord keybinds while using privileged application, is (at the time of writing) vulnerable to a Local Privilege Escalation attack. The helper application ships with a Windows Service that is used to restart the helper with elevated privileges. This functionality can be abused by malicious applications to run any arbitrary application with elevated privileges.

## Context: Windows Executable Image loading

The main portion of this exploit relies on a quirk in how Windows loads executable images in memory. The normal order of operations look something like this (simplified):

- An application wants to execute another program
- The application opens a handle to the target file
- The application asks the Windows kernel to map the image using `NtCreateSection` and the `SEC_IMAGE` option.
- The Windows kernel maps the image into memory, performing relocations and other necessary things for running programs.
- The application launches the program and points the image to the mapped image created with `NtCreateSection`

The quirk lies in the fact that `NtCreateSection` only maps an image once. If the same executable image is already mapped into memory, the contents are never read from disk, and a pointer to the existing section is returned instead. This is what I believe done as a performance optimization, because why would you load the same file from disk multiple times if you already have it stored in memory?

Unfortunately, this behavior can be abused to make applications think they are launching one application, while in fact they are executing completely different code.

## Context: Discord System Helper

The Discord System Helper does not continuously run as a service. When Discord starts (and the system helper is installed), it launches the system helper as a standard program. The helper application then automatically elevates itself to Administrator by starting the installed helper service, and asking it to restart the application with elevated privileges.

As a security measure, the service checks the file it is going to execute, and looks for the `discord-code-sign-windows-admin` certificate. This is done to prevent any random application from using the service to gain Administrator privileges. Attempting to launch any executable not signed with that certificate should result in the service responding with the error `CryptQueryObject failed (0x80092009)` (invalid cert) or `No timestamp counter-signature found (0xFFFFFFFF)` (wrong cert).

## The exploit

So what is the problem then? The service checks the certificate, and if it doesn't match it doesn't run, and faking certificates is mathematically impossible.

Well if we use the quirk found inside the loading of executable images in Windows, we can trick the Discord System Helper service to think it will launch a trusted application, while in actuality it launches an application controlled by us. The exploit works as follows:

- We copy/write the application we would like to launch as Administrator to some writable directory (e.g. Documents). In this PoC we use `cmd.exe`, and place it in our current working directory.
- We open that copied file with a writable handle, as this allows us to **alter the image on disk after mapping it in memory**.
- We open the trusted `DiscordSystemHelper.exe` binary so we can copy its contents later.
- We map our target image into memory using the writable file handle and `NtCreateSection` + `SEC_IMAGE`.
- We **replace the contents of our target image with the contents of `DiscordSystemHelper.exe`**, so the file on disk looks like a trusted Discord binary.
- From this point onwards, any application running our target image think they are launching a signed Discord executable, while in fact it will just launch `cmd.exe` (or whatever file is used as the target binary).
- We now launch the Discord System Helper service and point it to our target binary, and give it the pipe name `relaunch-lpe`.
- We connect to the `\\.\pipe\discord-system-helper-relaunch-lpe` pipe and instruct it to perform a `ClientAdminRequest` (although during testing I was able to change the contents of the request significantly without alterting the behavior).
- We should now get an elevated command prompt window: the exploit was a success (check via `whoami /priv`, it should contain `SeDebugPrivilege`, even if disabled).

This exploit has a few requirements:

- The Discord System Helper service must be installed (of course)
- The user must be a member of the local Administrators group (otherwise the exploit fails with `could not get elevated token for this user account (0x800702E4)`)
- The target executable must be smaller than the size of `DiscordSystemHelper.exe` (additional bytes after would cause the valid signature to become invalid).

## Mitigations

Uninstall the Discord System Helper (Settings -> System -> System Helper -> Uninstall)

## How bad is this really?

To be honest this is not really something to worry about. There's quite a list of requirements to check off before you are vulnerable to this exploit, plus an attacker would already need to have access to your device.

If you still want to worry: BrokenPipe (LPE in Steam) has been known about for months, is still not patched, and is much worse than this (you don't need an admin account). Valve please fix.
