/*
    litmus bundled YARA rules: image-borne threats.
    ruleset_version = "2026.12.1"   (keep in sync with litmus.signatures.RULESET_VERSION)

    Curated for a low false-positive rate. A match means the bytes match the
    pattern; it is not a verdict on intent. Rules about payloads hidden inside
    an image require a real image signature at offset 0; rules about files
    disguised as images (MVG/MSL, SVG) check the document start instead.
    Each rule carries meta: description, reference, severity, author.
*/

private rule litmus_image_magic
{
    condition:
        uint32be(0) == 0x89504E47                                       // PNG
        or (uint16be(0) == 0xFFD8 and uint8(2) == 0xFF)                 // JPEG
        or uint32be(0) == 0x47494638                                    // GIF8
        or (uint32be(0) == 0x52494646 and uint32be(8) == 0x57454250)    // RIFF....WEBP
        or (uint16be(0) == 0x424D and uint32(6) == 0)                   // BMP (reserved = 0)
        or uint32be(0) == 0x49492A00 or uint32be(0) == 0x4D4D002A       // TIFF
        or (uint32be(0) == 0x00000100 and uint16(4) > 0)                // ICO
        or (uint32be(4) == 0x66747970 and (                             // ISO-BMFF ftyp
                uint32be(8) == 0x68656963 or uint32be(8) == 0x68656978  // heic heix
             or uint32be(8) == 0x6865696D or uint32be(8) == 0x68656973  // heim heis
             or uint32be(8) == 0x68657663 or uint32be(8) == 0x68657678  // hevc hevx
             or uint32be(8) == 0x6D696631 or uint32be(8) == 0x6D736631  // mif1 msf1
             or uint32be(8) == 0x61766966 or uint32be(8) == 0x61766973  // avif avis
           ))
}

// An XML/SVG document starts with "<", optionally after a UTF-8 BOM or
// whitespace. This keeps the SVG rules off source code that merely mentions
// the markers (including this file).
private rule litmus_markup_start
{
    condition:
        uint8(0) == 0x3C
        or (uint16be(0) == 0xEFBB and uint8(2) == 0xBF)
        or uint8(0) == 0x20 or uint8(0) == 0x09 or uint8(0) == 0x0A or uint8(0) == 0x0D
}

// A standalone SVG document: markup start, an "<svg" element in the first
// 4 KiB, and no HTML, template or script element before it (so an HTML page
// or a Vue/Svelte component with inline SVG is not treated as an SVG file).
private rule litmus_svg_document
{
    strings:
        $svg = /<svg[\s>]/
        $h1 = "<html" nocase
        $h2 = "<!doctype html" nocase
        $h3 = "<head" nocase
        $h4 = "<body" nocase
        $h5 = "<template" nocase
        $h6 = "<script" nocase
        $h7 = "<div" nocase
        $h8 = "<style" nocase
    condition:
        filesize < 16MB and litmus_markup_start and $svg in (0..4096)
        and not for any of ($h*) : ( @ < @svg[1] )
}

rule litmus_php_in_image : webshell image
{
    meta:
        description = "PHP code inside an image file"
        reference = "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"
        severity = "high"
        author = "litmus"
    strings:
        $open1 = "<?php" nocase
        $open2 = "<?="
        $f1 = "system(" nocase
        $f2 = "exec(" nocase
        $f3 = "passthru(" nocase
        $f4 = "shell_exec(" nocase
        $f5 = "eval(" nocase
        $f6 = "assert(" nocase
        $f7 = "base64_decode(" nocase
        $g1 = "$_GET"
        $g2 = "$_POST"
        $g3 = "$_REQUEST"
    condition:
        litmus_image_magic and any of ($open*) and (any of ($f*) or any of ($g*))
}

rule litmus_jsp_asp_in_image : webshell image
{
    meta:
        description = "JSP or ASP web-shell code inside an image file"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
        severity = "high"
        author = "litmus"
    strings:
        $jsp1 = "<%@ page" nocase
        $jsp2 = "Runtime.getRuntime().exec"
        $asp1 = /<%\s{0,8}eval\s{0,8}\(?\s{0,8}request/ nocase
        $asp2 = "eval(Request" nocase
    condition:
        litmus_image_magic and any of them
}

rule litmus_imagetragick_mvg_msl : imagetragick disguised
{
    meta:
        description = "ImageMagick MVG/MSL script with a command, file or URL payload (ImageTragick)"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2016-3714"
        reference2 = "https://imagetragick.com/"
        severity = "high"
        author = "litmus"
    strings:
        $mvg1 = "push graphic-context"
        $mvg2 = /viewbox\s+0\s+0/
        $msl_root = "<image>"
        $msl_read = "<read filename="
        $msl_write = "<write filename="
        $p_url_pipe = /url\([^)\n]{0,512}\|/
        $p_ephemeral = "ephemeral:"
        $p_msl = "msl:"
        $p_label = "label:@"
    condition:
        filesize < 1MB and (
            ((any of ($mvg*) in (0..256)) and any of ($p_*))
            or ($msl_root in (0..512) and $msl_read and $msl_write)
        )
}

rule litmus_gifar_jar_polyglot : polyglot image
{
    meta:
        description = "Image that is also a Java archive (GIFAR-style polyglot)"
        reference = "https://attack.mitre.org/techniques/T1027/009/"
        severity = "high"
        author = "litmus"
    strings:
        $cd = { 50 4B 01 02 }
        $manifest = "META-INF/MANIFEST.MF"
    condition:
        litmus_image_magic and $cd and (
            $manifest
            // A central-directory entry whose file name ends in ".class":
            // the name starts at +46 and its length is the uint16 at +28.
            or for any i in (1..#cd) : (
                uint32be(@cd[i] + 40 + uint16(@cd[i] + 28)) == 0x2E636C61
                and uint16be(@cd[i] + 44 + uint16(@cd[i] + 28)) == 0x7373
            )
        )
}

rule litmus_html_script_polyglot : polyglot image
{
    meta:
        description = "HTML script or frame markup inside an image file"
        reference = "https://cwe.mitre.org/data/definitions/79.html"
        severity = "medium"
        author = "litmus"
    strings:
        $s1 = /<script[\s>\/]/ nocase
        $s2 = "<iframe" nocase
        $s3 = /onerror\s{0,8}=/ nocase
        $s4 = "javascript:" nocase
    condition:
        litmus_image_magic and any of them
}

rule litmus_svg_xxe : svg xxe disguised
{
    meta:
        description = "SVG declares an external XML entity (XXE: local file read or request forgery)"
        reference = "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"
        severity = "high"
        author = "litmus"
    strings:
        $ext = /<!ENTITY[^>]{0,512}(SYSTEM|PUBLIC)[^>]{0,512}["'](file|https?|ftp|expect|php|jar|netdoc|gopher):/
    condition:
        litmus_svg_document and $ext
}

rule litmus_svg_script_exfil : svg xss disguised
{
    meta:
        description = "SVG script that reads cookies, redirects, decodes or sends data"
        reference = "https://owasp.org/www-community/attacks/xss/"
        severity = "high"
        author = "litmus"
    strings:
        $script = "<script"
        $x1 = "document.cookie"
        $x2 = "fetch("
        $x3 = "XMLHttpRequest"
        $x4 = "atob("
        $x5 = "eval("
        $x6 = "window.location"
    condition:
        litmus_svg_document and $script and any of ($x*)
}

rule litmus_pe_elf_in_image : executable image
{
    meta:
        description = "Windows (PE) or Linux (ELF) executable inside an image file"
        reference = "https://attack.mitre.org/techniques/T1027/003/"
        severity = "high"
        author = "litmus"
    strings:
        // Standard DOS header (MSVC, MinGW, Go, Rust and most linkers emit it).
        $mz = { 4D 5A 90 00 03 00 00 00 }
        // ELF magic, class 32/64, data LSB/MSB, version 1.
        $elf = { 7F 45 4C 46 (01 | 02) (01 | 02) 01 }
    condition:
        litmus_image_magic and (
            for any i in (1..#mz) : (
                @mz[i] > 0
                and uint32(@mz[i] + 0x3C) < 0x1000
                and uint32(@mz[i] + uint32(@mz[i] + 0x3C)) == 0x00004550
            )
            or for any i in (1..#elf) : ( @elf[i] > 0 )
        )
}
