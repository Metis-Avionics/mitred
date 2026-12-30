# FormAssembly — verification (2026-12-30)
Full code read of the only PHP file (wp_formassembly.php, v3.0.3). Adjacent-variant checks against the P1 map:
- CVE-2024-13501 class (shortcode attribute XSS): `style` attribute is passed through htmlspecialchars(..., ENT_QUOTES) in both iframe and REST branches; iframe style attribute likewise escaped. Class NOT present in 3.0.3.
- CVE-2022-45852 class (file read): no file-read/include of user input exists in 3.0.3. NOT present.
- resolve_host_url(): shortname stripped to [a-zA-Z0-9.-], server attribute restricted by regex to *.tfaforms.net / *.govfa.net hosts. Host-injection class closed.
- Lead F1 (tfa_next): see gate record. Not confirmed.
Survivors: 0. VDP-class programme: no paid validation possible regardless.
