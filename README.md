# 🛡️ AUR Auditor

A simple and fast CLI tool to scan installed Arch Linux User Repository (AUR) packages for known vulnerabilities and malicious flags.

This tool interacts with the [AUR Audit API](https://wtako.net/services/aur-audit) created by [wtako.net](https://wtako.net).

## ✨ Features

- **Multiple Input Methods**: Check specific packages, read a list from a file, or auto-scan all locally installed AUR packages (`pacman -Qqm`).
- **Batch Processing**: Automatically splits large package lists into batches to prevent URL length limits.
- **Multilingual**: Supports English and Russian (auto-detects system language, can be forced with `-lang`).
- **Flexible Output**: Print results directly to the terminal or save them to a text file.
- **Zero Dependencies**: Uses only the Go standard library.

## 🚀 Installation

### From Source (Requires Go 1.21+)
```bash
git clone https://github.com/EvilHamster2456/aur-auditor
cd aur-auditor
go build -ldflags="-s -w" -o aur-auditor main.go
```

### Make it global (optional)
```bash
sudo mv aur-auditor /usr/local/bin/
```

## 📖 Usage

```text
AUR Auditor — compromised Arch Linux (AUR) packages scanner

Usage:
  aur-auditor [OPTIONS] [PACKAGES...]

OPTIONS:
  -auto       Automatically get list of packages via 'pacman -Qqm'
  -f string   File with list of packages to check (one package per line)
  -lang string
              Interface language (ru, en). Default is auto-detected
  -o string   File to save the result (if not specified, output to terminal)

EXAMPLES:
  # Check specific packages and print to terminal:
  aur-auditor package1 package2

  # Automatically check all installed AUR packages:
  aur-auditor --auto -o report.txt

  # Load list of packages from a text file:
  aur-auditor -f packages.txt
```

## 📊 Output Example

```text
=== Package Audit Results ===

Package: xone-dkms-bin (Version: 0.5.8-2)
Description: Modern Linux driver for Xbox One and Xbox Series X|S controllers
Status: scanned | URL: https://aur.archlinux.org/packages/xone-dkms-bin
[!] WARNING: Issues found: 2 (Black: 0, Red: 2, Yellow: 0)
  --- Red flags (2) ---
  1. Binary executable found (ELF): minifier
  2. Binary contains command execution...

TOTAL: Checked 2 packages. Safe: 1. With warnings: 1.

Data provided by AUR Audit Service (Author: wtako.net)
https://wtako.net/services/aur-audit
```

## 🙏 Credits

- **API Author**: [wtako.net](https://wtako.net)
- **API Documentation**: [AUR Audit Docs](https://wtako.net/services/aur-audit)
- **CLI Tool Author**: EvilHamster2456

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
```
