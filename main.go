package main

import (
    "bytes"
    "encoding/json"
    "flag"
    "fmt"
    "io"
    "log"
    "net/http"
    "net/url"
    "os"
    "os/exec"
    "strings"
)

// Structures matching the API response
type AuditResponse struct {
    Packages map[string]PackageInfo `json:"packages"`
}

type PackageInfo struct {
    PackageName string   `json:"packageName"`
    Description string   `json:"description"`
    Status      string   `json:"status"`
    Version     string   `json:"version"`
    AurUrl      string   `json:"aurUrl"`
    BlackFlags  []string `json:"blackFlags"`
    RedFlags    []string `json:"redFlags"`
    YellowFlags []string `json:"yellowFlags"`
}

// LangStrings stores all text messages used in the program
type LangStrings struct {
    AppTitle      string
    UsageTitle    string
    UsageString   string
    OptionsTitle  string
    ExamplesTitle string
    ExManual      string
    ExAuto        string
    ExFile        string
    OptOutput     string
    OptAuto       string
    OptFile       string
    OptLang       string
    AutoFetching  string
    FoundPackages string
    EmptyList     string
    FileReading   string
    FileLoaded    string
    FileEmpty     string
    NoData        string
    Safe          string
    Danger        string
    BlackFlags    string
    RedFlags      string
    YellowFlags   string
    ReportTitle   string
    PackageLine   string
    DescLine      string
    StatusLine    string
    SummaryLine   string
    SavedToFile   string
    PacmanError   string
    NetError      string
    ReadError     string
    APIError      string
    CreditLine    string
}

// Translation dictionary
var translations = map[string]LangStrings{
    "ru": {
        AppTitle:      "AUR Auditor — сканер скомпрометированных пакетов Arch Linux User Repository (AUR)",
        UsageTitle:    "Использование:",
        UsageString:   "  %s [ОПЦИИ] [ПАКЕТЫ...]\n\n",
        OptionsTitle:  "ОПЦИИ:",
        ExamplesTitle: "ПРИМЕРЫ:",
        ExManual:      "  # Проверить конкретные пакеты и вывести в терминал:\n  %s package1 package2\n\n",
        ExAuto:        "  # Автоматически проверить все установленные AUR-пакеты:\n  %s --auto -o report.txt\n\n",
        ExFile:        "  # Загрузить список пакетов из текстового файла:\n  %s -f packages.txt\n\n",
        OptOutput:     "Файл для сохранения результата (если не указан, вывод в терминал)",
        OptAuto:       "Автоматически получить список пакетов через 'pacman -Qqm'",
        OptFile:       "Файл со списком пакетов для проверки (один пакет на строку)",
        OptLang:       "Язык интерфейса (ru, en). По умолчанию определяется автоматически",
        AutoFetching:  "Режим --auto: Получение списка AUR пакетов через pacman -Qqm...",
        FoundPackages: "Найдено пакетов для проверки: %d\n\n",
        EmptyList:     "Список пакетов пуст. Выход.",
        FileReading:   "Чтение списка пакетов из файла: %s...\n",
        FileLoaded:    "Загружено пакетов для проверки: %d\n\n",
        FileEmpty:     "Файл '%s' пуст или не содержит названий пакетов. Выход.",
        NoData:        "[?] Пакет '%s': Нет данных от API.\n\n",
        Safe:          "[+] Уязвимостей (флагов) не найдено.\n",
        Danger:        "[!] ВНИМАНИЕ: Найдено проблем: %d (Черные: %d, Красные: %d, Желтые: %d)\n",
        BlackFlags:    "  --- Черные флаги (%d) ---\n",
        RedFlags:      "  --- Красные флаги (%d) ---\n",
        YellowFlags:   "  --- Желтые флаги (%d) ---\n",
        ReportTitle:   "=== Результаты аудита пакетов ===\n\n",
        PackageLine:   "Пакет: %s (Версия: %s)\n",
        DescLine:      "Описание: %s\n",
        StatusLine:    "Статус: %s | Ссылка: %s\n",
        SummaryLine:   "ИТОГО: Проверено %d пакетов. Безопасных: %d. С предупреждениями: %d.\n",
        SavedToFile:   "Результат успешно сохранен в файл: %s\n",
        PacmanError:   "Ошибка при выполнении 'pacman -Qqm': %v. Убедитесь, что pacman установлен.",
        NetError:      "Предупреждение: ошибка сети: %v\n",
        ReadError:     "Предупреждение: ошибка чтения: %v\n",
        APIError:      "Предупреждение: API вернуло %s для части пакетов\n",
        CreditLine:    "\nДанные предоставлены сервисом AUR Audit (Автор: Saren - wtako.net)\nhttps://wtako.net/services/aur-audit\n",
    },
    "en": {
        AppTitle:      "AUR Auditor — compromised Arch Linux User Repository (AUR) packages scanner",
        UsageTitle:    "Usage:",
        UsageString:   "  %s [OPTIONS] [PACKAGES...]\n\n",
        OptionsTitle:  "OPTIONS:",
        ExamplesTitle: "EXAMPLES:",
        ExManual:      "  # Check specific packages and print to terminal:\n  %s package1 package2\n\n",
        ExAuto:        "  # Automatically check all installed AUR packages:\n  %s --auto -o report.txt\n\n",
        ExFile:        "  # Load list of packages from a text file:\n  %s -f packages.txt\n\n",
        OptOutput:     "File to save the result (if not specified, output to terminal)",
        OptAuto:       "Automatically get list of packages via 'pacman -Qqm'",
        OptFile:       "File with list of packages to check (one package per line)",
        OptLang:       "Interface language (ru, en). Default is auto-detected",
        AutoFetching:  "--auto mode: Fetching AUR package list via pacman -Qqm...",
        FoundPackages: "Found packages to check: %d\n\n",
        EmptyList:     "Package list is empty. Exiting.",
        FileReading:   "Reading package list from file: %s...\n",
        FileLoaded:    "Loaded packages to check: %d\n\n",
        FileEmpty:     "File '%s' is empty or contains no package names. Exiting.",
        NoData:        "[?] Package '%s': No data from API.\n\n",
        Safe:          "[+] No vulnerabilities (flags) found.\n",
        Danger:        "[!] WARNING: Issues found: %d (Black: %d, Red: %d, Yellow: %d)\n",
        BlackFlags:    "  --- Black flags (%d) ---\n",
        RedFlags:      "  --- Red flags (%d) ---\n",
        YellowFlags:   "  --- Yellow flags (%d) ---\n",
        ReportTitle:   "=== Package Audit Results ===\n\n",
        PackageLine:   "Package: %s (Version: %s)\n",
        DescLine:      "Description: %s\n",
        StatusLine:    "Status: %s | URL: %s\n",
        SummaryLine:   "TOTAL: Checked %d packages. Safe: %d. With warnings: %d.\n",
        SavedToFile:   "Result successfully saved to file: %s\n",
        PacmanError:   "Error executing 'pacman -Qqm': %v. Make sure pacman is installed.",
        NetError:      "Warning: network error: %v\n",
        ReadError:     "Warning: read error: %v\n",
        APIError:      "Warning: API returned %s for a batch of packages\n",
        CreditLine:    "\nData provided by AUR Audit Service (Author: Saren - wtako.net)\nhttps://wtako.net/services/aur-audit\n",
    },
}

// Detect system language using the LANG environment variable
func detectLang() string {
    langEnv := os.Getenv("LANG")
    if strings.Contains(strings.ToLower(langEnv), "ru") {
        return "ru"
    }
    return "en"
}

// Quick language lookup for help (-h) to work before flag.Parse() is called
func getLangForUsage() string {
    for i, arg := range os.Args {
        if arg == "-lang" || arg == "--lang" {
            if i+1 < len(os.Args) {
                return os.Args[i+1]
            }
        }
        if strings.HasPrefix(arg, "-lang=") {
            return strings.TrimPrefix(arg, "-lang=")
        }
        if strings.HasPrefix(arg, "--lang=") {
            return strings.TrimPrefix(arg, "--lang=")
        }
    }
    return detectLang()
}

func main() {
    defaultLang := detectLang()

    // Configure flags
    langCode := flag.String("lang", defaultLang, "Interface language")
    outputFile := flag.String("o", "", "Output file")
    autoMode := flag.Bool("auto", false, "Auto mode")
    inputFile := flag.String("f", "", "Input file")

    // Configure custom help message
    flag.Usage = func() {
        langStr := getLangForUsage()
        T, ok := translations[langStr]
        if !ok {
            T = translations["en"]
        }

        fmt.Fprintf(flag.CommandLine.Output(), "%s\n\n", T.AppTitle)
        fmt.Fprintf(flag.CommandLine.Output(), "%s\n", T.UsageTitle)
        fmt.Fprintf(flag.CommandLine.Output(), T.UsageString, os.Args[0])
        fmt.Fprintf(flag.CommandLine.Output(), "%s\n", T.OptionsTitle)

        fmt.Fprintf(flag.CommandLine.Output(), "  -auto       %s\n", T.OptAuto)
        fmt.Fprintf(flag.CommandLine.Output(), "  -f string   %s\n", T.OptFile)
        fmt.Fprintf(flag.CommandLine.Output(), "  -lang string\n              %s (default: %s)\n", T.OptLang, defaultLang)
        fmt.Fprintf(flag.CommandLine.Output(), "  -o string   %s\n", T.OptOutput)

        fmt.Fprintf(flag.CommandLine.Output(), "\n%s\n", T.ExamplesTitle)
        fmt.Fprintf(flag.CommandLine.Output(), T.ExManual, os.Args[0])
        fmt.Fprintf(flag.CommandLine.Output(), T.ExAuto, os.Args[0])
        fmt.Fprintf(flag.CommandLine.Output(), T.ExFile, os.Args[0])

        // Add copyright information to the help output
        fmt.Fprintf(flag.CommandLine.Output(), T.CreditLine)
    }

    // Parse flags
    flag.Parse()

    // Load language AFTER parsing
    T, ok := translations[*langCode]
    if !ok {
        T = translations["en"]
    }

    var packages []string

    // Package list retrieval logic
    if *autoMode {
        fmt.Println(T.AutoFetching)
        cmd := exec.Command("pacman", "-Qqm")
        var out bytes.Buffer
        cmd.Stdout = &out

        err := cmd.Run()
        if err != nil {
            log.Fatalf(T.PacmanError, err)
        }
        packages = strings.Fields(out.String())

        if len(packages) == 0 {
            fmt.Println(T.EmptyList)
            os.Exit(0)
        }
        fmt.Printf(T.FoundPackages, len(packages))

    } else if *inputFile != "" {
        fmt.Printf(T.FileReading, *inputFile)
        content, err := os.ReadFile(*inputFile)
        if err != nil {
            log.Fatalf("Error: %v", err)
        }
        packages = strings.Fields(string(content))

        if len(packages) == 0 {
            fmt.Printf(T.FileEmpty, *inputFile)
            os.Exit(0)
        }
        fmt.Printf(T.FileLoaded, len(packages))

    } else {
        packages = flag.Args()
    }

    if len(packages) == 0 {
        flag.Usage()
        os.Exit(1)
    }

    // Final structure for results
    var auditResults AuditResponse
    auditResults.Packages = make(map[string]PackageInfo)

    // Split packages into batches of 50 to avoid exceeding URL length limits
    const batchSize = 50
    for i := 0; i < len(packages); i += batchSize {
        end := i + batchSize
        if end > len(packages) {
            end = len(packages)
        }
        batch := packages[i:end]

        baseURL := "https://aur-audit.wtako.net/package-analysis"
        params := url.Values{}
        params.Add("names", strings.Join(batch, ","))
        fullURL := baseURL + "?" + params.Encode()

        req, err := http.NewRequest("GET", fullURL, nil)
        if err != nil {
            log.Fatalf("Request creation error: %v", err)
        }

        req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AUR-Auditor/1.0")
        req.Header.Set("Accept", "application/json")

        client := &http.Client{}
        resp, err := client.Do(req)
        if err != nil {
            log.Printf(T.NetError, err)
            continue
        }

        body, err := io.ReadAll(resp.Body)
        resp.Body.Close()
        if err != nil {
            log.Printf(T.ReadError, err)
            continue
        }

        if resp.StatusCode != http.StatusOK {
            log.Printf(T.APIError, resp.Status)
            continue
        }

        var batchResults AuditResponse
        if err := json.Unmarshal(body, &batchResults); err == nil {
            for k, v := range batchResults.Packages {
                auditResults.Packages[k] = v
            }
        }
    }

    // Generate the report
    var reportBuilder strings.Builder
    reportBuilder.WriteString(T.ReportTitle)

    safeCount := 0
    dangerCount := 0

    for _, pkg := range packages {
        info, found := auditResults.Packages[pkg]
        if !found {
            reportBuilder.WriteString(fmt.Sprintf(T.NoData, pkg))
            continue
        }

        totalFlags := len(info.BlackFlags) + len(info.RedFlags) + len(info.YellowFlags)

        reportBuilder.WriteString(fmt.Sprintf(T.PackageLine, pkg, info.Version))
        reportBuilder.WriteString(fmt.Sprintf(T.DescLine, info.Description))
        reportBuilder.WriteString(fmt.Sprintf(T.StatusLine, info.Status, info.AurUrl))

        if totalFlags == 0 {
            reportBuilder.WriteString(T.Safe)
            safeCount++
        } else {
            reportBuilder.WriteString(fmt.Sprintf(T.Danger, totalFlags, len(info.BlackFlags), len(info.RedFlags), len(info.YellowFlags)))
            dangerCount++

            if len(info.BlackFlags) > 0 {
                reportBuilder.WriteString(fmt.Sprintf(T.BlackFlags, len(info.BlackFlags)))
                for i, flag := range info.BlackFlags {
                    reportBuilder.WriteString(fmt.Sprintf("  %d. %s\n", i+1, flag))
                }
            }
            if len(info.RedFlags) > 0 {
                reportBuilder.WriteString(fmt.Sprintf(T.RedFlags, len(info.RedFlags)))
                for i, flag := range info.RedFlags {
                    reportBuilder.WriteString(fmt.Sprintf("  %d. %s\n", i+1, flag))
                }
            }
            if len(info.YellowFlags) > 0 {
                reportBuilder.WriteString(fmt.Sprintf(T.YellowFlags, len(info.YellowFlags)))
                for i, flag := range info.YellowFlags {
                    reportBuilder.WriteString(fmt.Sprintf("  %d. %s\n", i+1, flag))
                }
            }
        }
        reportBuilder.WriteString("\n")
    }

    reportBuilder.WriteString(fmt.Sprintf(T.SummaryLine, len(packages), safeCount, dangerCount))

    // Add copyright information to the final report
    reportBuilder.WriteString(T.CreditLine)

    report := reportBuilder.String()

    // Output the result
    if *outputFile != "" {
        err := os.WriteFile(*outputFile, []byte(report), 0644)
        if err != nil {
            log.Fatalf("File write error: %v", err)
        }
        fmt.Printf(T.SavedToFile, *outputFile)
    } else {
        fmt.Println(report)
    }
}
