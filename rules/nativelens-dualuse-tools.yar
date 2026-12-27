// SPDX-License-Identifier: MIT
// Dual-use tools: programs that are made for administration, recovery or testing and that malware carries or imitates. Written by hand for NativeLens from the texts
// that these programs hold (names, vendor, copyright, debug paths, command line switches, service names); no rule of another project was copied.
// A hit says: the file holds the texts of this tool. It does not say the tool is unchanged (nothing is compared with a hash of the original), and it does not say
// that anyone misuses it: the finding is where it is found (a copy inside another program, a dropped file, a tool next to a malware family).
// Level 1: notable. Marker rules (one vendor) are level 0.
// Checked against: the two NirSoft programs inside the sample 4f4129e8f79bde10... (strings seen there), the rest from the public descriptions of the tools.

rule tool_nirsoft_marker
{
    meta:
        category = "Dual-use tool"
        capability = "Made by NirSoft (vendor texts in the file)"
        level = 0
        note = "NirSoft makes many small recovery and system tools, some of them read saved passwords. Malware likes to carry them."
    strings:
        $a1 = "nirsoft.net" ascii wide nocase
        $a2 = "Nir Sofer" ascii wide
        $a3 = "NirSoft" ascii wide
    condition:
        uint16(0) == 0x5A4D and (any of ($a1, $a2) or (#a3 >= 2))
}

rule tool_nirsoft_password_recovery
{
    meta:
        category = "Dual-use tool"
        capability = "NirSoft password recovery tool (reads saved passwords)"
        level = 1
        note = "A NirSoft tool that reads stored logins (browser, mail, network, wireless keys). Legitimate for the owner of the data; in a foreign program it is a password stealer part."
    strings:
        $v1 = "nirsoft.net" ascii wide nocase
        $v2 = "Nir Sofer" ascii wide
        $sw1 = "/stext" ascii wide nocase
        $sw2 = "/scomma" ascii wide nocase
        $sw3 = "/shtml" ascii wide nocase
        $sw4 = "/sxml" ascii wide nocase
        $p1 = "Password" ascii wide
        $p2 = "PassView" ascii wide nocase
        $p3 = "Password Recovery" ascii wide nocase
        $pdb = /\\[A-Za-z0-9_ ]+\\Command-Line\\[A-Za-z0-9_]+\.pdb/ ascii
    condition:
        uint16(0) == 0x5A4D and (any of ($v1, $v2)) and (2 of ($sw*) or $pdb) and any of ($p1, $p2, $p3)
}

rule tool_sysinternals_marker
{
    meta:
        category = "Dual-use tool"
        capability = "Made by Sysinternals (Microsoft)"
        level = 0
        note = "Sysinternals tools are signed by Microsoft; a copy without the signature or inside another program is worth a look."
    strings:
        $a1 = "sysinternals.com" ascii wide nocase
        $a2 = "Mark Russinovich" ascii wide
        $a3 = "Sysinternals" ascii wide
        $a4 = "-accepteula" ascii wide nocase
        $a5 = "/accepteula" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (any of ($a1, $a2) or (#a3 >= 2 and any of ($a4, $a5)))
}

rule tool_psexec
{
    meta:
        category = "Dual-use tool"
        capability = "PsExec (runs programs on other machines through a service)"
        level = 1
        note = "Sysinternals PsExec and clones. Used by administrators and by ransomware for the spread in a network."
    strings:
        $s1 = "PSEXESVC" ascii wide
        $s2 = "PsExec" ascii wide
        $s3 = "sysinternals" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $s1 and any of ($s2, $s3)
}

rule tool_procdump
{
    meta:
        category = "Dual-use tool"
        capability = "ProcDump (writes the memory of a process to a file)"
        level = 1
        note = "Sysinternals ProcDump. Used to read credentials from the memory of lsass."
    strings:
        $s1 = "ProcDump" ascii wide
        $s2 = "sysinternals" ascii wide nocase
        $s3 = "MiniDumpWriteDump" ascii
    condition:
        uint16(0) == 0x5A4D and $s1 and $s2 and $s3
}

rule tool_process_explorer_driver
{
    meta:
        category = "Dual-use tool"
        capability = "Process Explorer driver name (PROCEXP152)"
        level = 1
        note = "The driver of Process Explorer is used by tools that stop security programs. In a foreign program this is a sign of that."
    strings:
        $d1 = "PROCEXP152" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $d1
}

rule tool_mimikatz
{
    meta:
        category = "Dual-use tool"
        capability = "mimikatz (reads passwords and tickets from memory)"
        level = 1
        note = "Credential tool by Benjamin Delpy; used in penetration tests and in attacks."
    strings:
        $m1 = "mimikatz" ascii wide nocase
        $m2 = "gentilkiwi" ascii wide nocase
        $m3 = "sekurlsa::" ascii wide nocase
        $m4 = "Benjamin DELPY" ascii wide
        $m5 = "kerberos::" ascii wide nocase
        $m6 = "lsadump::" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule tool_rclone
{
    meta:
        category = "Dual-use tool"
        capability = "rclone (copies files to cloud storage)"
        level = 1
        note = "A file sync tool that is often used to send stolen data out."
    strings:
        $r1 = "rclone.org" ascii wide
        $r2 = "Nick Craig-Wood" ascii wide
        $r3 = "rclone" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($r1, $r2) and #r3 >= 5
}

rule tool_putty_family
{
    meta:
        category = "Dual-use tool"
        capability = "PuTTY family (SSH, plink, pscp)"
        level = 0
        note = "Remote administration clients by Simon Tatham. Normal on admin machines; plink can open tunnels."
    strings:
        $t1 = "Simon Tatham" ascii wide
        $t2 = "PuTTY" ascii wide
        $t3 = "plink" ascii wide nocase
        $t4 = "pscp" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $t1 and $t2 and any of ($t3, $t4)
}

rule tool_process_hacker
{
    meta:
        category = "Dual-use tool"
        capability = "Process Hacker / System Informer (process tool with a driver)"
        level = 0
        note = "A process viewer that can also kill protected processes through its driver (KProcessHacker)."
    strings:
        $p1 = "Process Hacker" ascii wide
        $p2 = "KProcessHacker" ascii wide
        $p3 = "System Informer" ascii wide
        $p4 = "wj32" ascii wide
    condition:
        uint16(0) == 0x5A4D and (($p1 or $p3) and any of ($p2, $p4))
}

rule tool_bloodhound_collectors
{
    meta:
        category = "Dual-use tool"
        capability = "BloodHound / SharpHound (maps Active Directory)"
        level = 1
        note = "Penetration test and attack tool for Active Directory."
    strings:
        $b1 = "SharpHound" ascii wide
        $b2 = "BloodHound" ascii wide
    condition:
        uint16(0) == 0x5A4D and $b1 and $b2
}
