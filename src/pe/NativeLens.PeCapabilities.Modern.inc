// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
// The capability rules for what is done today (credential stores of browsers and clients, PowerShell and script hosts, security software, remote control,
// exfiltration channels, miners, persistence and impact). Generated from the rule list of the tools folder; do not edit by hand.
// A rule is satisfied when every requirement (separated by +) is met by one of its alternatives (separated by |); s: is a text in the file.
const
  ModernRules: array[0..32] of TRule = (
    (Category: 'Credentials'; Name: 'Reads browser password and cookie stores'; Level: 2;
      Needs: 's:login data|s:logins.json|s:key4.db|s:cookies.sqlite|s:\local state|s:web data + CryptUnprotectData|BCryptDecrypt|NCryptDecrypt|BCryptOpenAlgorithmProvider';
      Note: 'Chromium and Firefox profiles hold passwords and cookies. Password managers and backup tools read them too.'),
    (Category: 'Credentials'; Name: 'Reads logins of mail, FTP, SSH and chat clients'; Level: 2;
      Needs: 's:recentservers.xml|s:sitemanager.xml|s:\thunderbird\profiles|s:\outlook\profiles|s:\pidgin\accounts|s:\putty\sessions|s:winscp 2\sessions|s:\.ssh\id_rsa|s:signons.sqlite|s:\discord\local storage|s:\telegram desktop\tdata';
      Note: 'The places where other programs keep their logins.'),
    (Category: 'Credentials'; Name: 'Looks for crypto wallets and password vaults'; Level: 2;
      Needs: 's:wallet.dat|s:\exodus\|s:metamask|s:\electrum\wallets|s:\bitcoin\wallet|s:.kdbx|s:\bitwarden|s:\atomic\local storage';
      Note: 'File names of wallets and vaults; backup tools list them too.'),
    (Category: 'Credentials'; Name: 'Reads the registry hives with the password hashes'; Level: 2;
      Needs: 's:\config\sam|s:ntds.dit|s:hklm\sam|s:reg save hklm\s';
      Note: 'The SAM and NTDS files hold the hashes of the accounts.'),
    (Category: 'Credentials'; Name: 'Shows a fake password dialog'; Level: 1;
      Needs: 'CredUIPromptForCredentials|CredUIPromptForWindowsCredentials';
      Note: 'Phishing of a password looks like this; many programs ask for a login with it too.'),
    (Category: 'Credentials'; Name: 'Reads the Windows 9x password cache'; Level: 1;
      Needs: 'WNetEnumCachedPasswords|s:wnetenumcachedpasswords|s:.pwl';
      Note: 'A technique of Windows 95 to ME: it does nothing on a current system.'),
    (Category: 'Credentials'; Name: 'Reads Wi-Fi keys'; Level: 1;
      Needs: 's:wlan show profile|s:key=clear|WlanGetProfile';
      Note: 'Wi-Fi tools do it too.'),
    (Category: 'Execution'; Name: 'Starts PowerShell'; Level: 1;
      Needs: 's:powershell|s:pwsh.exe|s:system.management.automation';
      Note: 'Administration scripts use PowerShell too.'),
    (Category: 'Execution'; Name: 'PowerShell with hidden, encoded or bypass options'; Level: 2;
      Needs: 's:powershell + s:-encodedcommand|s:-enc |s:-windowstyle hidden|s:-w hidden|s:-nop|s:-noprofile|s:-executionpolicy bypass|s:-ep bypass|s:invoke-expression|s:downloadstring|s:frombase64string';
      Note: 'These options hide the command or skip the checks.'),
    (Category: 'Execution'; Name: 'Runs scripts through the script host'; Level: 1;
      Needs: 's:wscript.exe|s:cscript.exe|s:mshta.exe|s:msscriptcontrol|s:scriptcontrol';
      Note: 'The script host runs VBScript and JScript.'),
    (Category: 'Execution'; Name: 'Compiles and runs C# or other code while it runs'; Level: 1;
      Needs: 's:csharpcodeprovider|s:compileassemblyfromsource|s:microsoft.csharp.csharpcodeprovider|s:\csc.exe|s:microsoft.codeanalysis.csharp|s:csharpscript|s:vbcodeprovider';
      Note: 'The program builds code at run time; build tools and plug-in hosts do it too.'),
    (Category: 'Execution'; Name: 'Hosts the .NET runtime in a native program'; Level: 1;
      Needs: 'CLRCreateInstance|CorBindToRuntimeEx|CorBindToRuntime + s:v4.0.30319|s:v2.0.50727';
      Note: 'A native program that loads .NET assemblies itself (the shape of "execute assembly"); programs with plug-ins do it too.'),
    (Category: 'Execution'; Name: 'Starts programs on other machines'; Level: 2;
      Needs: 's:psexec|s:\admin$|s:wmic /node|s:invoke-command -computername|s:winrs.exe';
      Note: 'Lateral movement in a network; administration tools do it too.'),
    (Category: 'Execution'; Name: 'Starts a process as another user'; Level: 1;
      Needs: 'CreateProcessWithLogonW|CreateProcessWithTokenW|CreateProcessAsUser|LogonUser';
      Note: ''),
    (Category: 'Execution'; Name: 'Adds users or changes groups'; Level: 2;
      Needs: 'NetUserAdd|NetLocalGroupAddMembers|NetUserSetInfo|s:net user /add|s:net localgroup administrators';
      Note: 'Creates accounts for later access; installers and administration tools do it too.'),
    (Category: 'Defense evasion'; Name: 'Stops security software'; Level: 2;
      Needs: 's:msmpeng|s:windefend|s:mpcmdrun|s:avp.exe|s:avgsvc|s:avastsvc|s:bdagent|s:mbamservice|s:mbam.exe|s:sophos|s:csfalconservice|s:cylancesvc|s:cbdefense|s:sentinelagent|s:ekrn.exe|s:nortonsecurity|s:mcshield|s:zonealarm|s:vsmon.exe + TerminateProcess|NtTerminateProcess|PostMessage|SendMessage|s:taskkill|s:sc stop|s:net stop|s:sc config';
      Note: 'Names of security products together with a call that ends a process or a service.'),
    (Category: 'Defense evasion'; Name: 'Turns off Windows protections through the registry'; Level: 2;
      Needs: 's:disabletaskmgr|s:disableregistrytools|s:enablelua|s:consentpromptbehavioradmin|s:disablecmd|s:disablelockworkstation + RegSetValueEx|RegSetKeyValue|s:reg add';
      Note: 'UAC, Task Manager and the registry editor are switched off like this; policies of administrators do it too.'),
    (Category: 'Defense evasion'; Name: 'Opens or turns off the firewall'; Level: 1;
      Needs: 's:netsh advfirewall|s:netsh firewall|s:set-netfirewallprofile|s:firewallpolicy\standardprofile';
      Note: 'Installers add exceptions like this.'),
    (Category: 'Defense evasion'; Name: 'Sets attributes of a new process (parent spoofing shape)'; Level: 0;
      Needs: 'InitializeProcThreadAttributeList + UpdateProcThreadAttribute';
      Note: 'With the attribute for the parent process the new process looks as if another program had started it. Runtimes (Rust, Go, Python) use the same calls to limit inherited handles, so this is only information.'),
    (Category: 'Defense evasion'; Name: 'Works on a hidden desktop (hVNC shape)'; Level: 1;
      Needs: 'CreateDesktop|CreateDesktopW + SetThreadDesktop + SwitchDesktop|OpenInputDesktop';
      Note: 'Remote control on a second desktop that the user does not see; sandboxes, kiosk programs and installers use desktops too.'),
    (Category: 'Control'; Name: 'Simulates keys and mouse'; Level: 1;
      Needs: 'SendInput|keybd_event|mouse_event';
      Note: 'Remote control and test programs do it.'),
    (Category: 'Control'; Name: 'Blocks the keyboard and mouse'; Level: 1;
      Needs: 'BlockInput';
      Note: 'Hides an action from the user; some tools use it for the time of a task.'),
    (Category: 'Control'; Name: 'Finds and ends windows and processes of other programs'; Level: 0;
      Needs: 'FindWindow|FindWindowEx|EnumWindows + PostMessage|SendMessage + TerminateProcess|NtTerminateProcess|EndTask';
      Note: 'The program closes other programs: the shape of a remote control or of a tool that stops security software.'),
    (Category: 'Control'; Name: 'Contains a remote access tool'; Level: 1;
      Needs: 's:rdpwrap|s:tightvnc|s:ultravnc|s:anydesk|s:rfb 003.00';
      Note: 'Remote access programs; some are legitimate, attackers use them too.'),
    (Category: 'Network'; Name: 'Sends data to chat and web services'; Level: 2;
      Needs: 's:discord.com/api/webhooks|s:discordapp.com/api/webhooks|s:api.telegram.org/bot|s:hooks.slack.com/services|s:pastebin.com/api|s:transfer.sh|s:gofile.io|s:anonfiles';
      Note: 'Attackers use these services as free servers for stolen data; legitimate bots use them too.'),
    (Category: 'Network'; Name: 'Tunnels or hidden services'; Level: 1;
      Needs: 's:ngrok.io|s:trycloudflare.com|s:serveo.net|s:.onion|s:\tor.exe|s:tor browser|s:bore.pub';
      Note: ''),
    (Category: 'Network'; Name: 'Mines cryptocurrency'; Level: 2;
      Needs: 's:stratum+tcp|s:stratum+ssl|s:xmrig|s:cryptonight';
      Note: ''),
    (Category: 'Network'; Name: 'Looks up its public address'; Level: 0;
      Needs: 's:api.ipify.org|s:ipinfo.io|s:ifconfig.me|s:checkip.amazonaws.com|s:icanhazip.com|s:ip-api.com';
      Note: ''),
    (Category: 'Persistence'; Name: 'Registry persistence beyond the Run key'; Level: 2;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:\appinit_dlls|s:\policies\explorer\run|s:\session manager\bootexecute|s:\classes\ms-settings\shell';
      Note: 'Places in the registry that start code early (AppInit DLLs, the policy Run key, boot execute, the UAC bypass with ms-settings); installers write some of them.'),
    (Category: 'Persistence'; Name: 'RunOnce key'; Level: 1;
      Needs: 'RegSetValueEx|RegCreateKeyEx|RegSetKeyValue + s:\currentversion\runonce';
      Note: 'Starts a program once at the next logon; setup programs use it for the steps after a restart.'),
    (Category: 'Persistence'; Name: 'Creates a service with sc'; Level: 1;
      Needs: 's:sc create|s:sc config|s:new-service';
      Note: ''),
    (Category: 'Impact'; Name: 'Turns off recovery and backups'; Level: 2;
      Needs: 's:bcdedit|s:recoveryenabled|s:wbadmin delete|s:wmic shadowcopy delete|s:resize shadowstorage';
      Note: 'Ransomware removes the ways back first; administration scripts use these commands too.'),
    (Category: 'Impact'; Name: 'Writes to the raw disk'; Level: 1;
      Needs: 's:\\.\physicaldrive|s:\\.\c: + WriteFile|DeviceIoControl';
      Note: 'Overwrites the boot sector or the disk (wipers, boot kits); disk tools do it too.')
  );
