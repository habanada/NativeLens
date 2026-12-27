rule demo_caya_ftp : server demo
{
    meta:
        description = "the banner of the Caya FTP server"
    strings:
        $a = "CAYA FTP Server" ascii
        $b = "Server: CAYA 1.0" ascii
    condition:
        any of them
}
rule demo_delphi_pe
{
    meta:
        description = "a PE file with the VCL resource names"
    strings:
        $r1 = "DVCLAL" wide
        $r2 = "PACKAGEINFO" wide
    condition:
        uint16(0) == 0x5A4D and all of them
}
