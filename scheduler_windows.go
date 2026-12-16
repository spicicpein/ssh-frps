//go:build windows

package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════════════
//  Запасной вариант автозапуска через Планировщик заданий Windows — на
//  случай, если регистрация как службы (service_windows.go) не работает в
//  конкретном окружении. Одна задача, несколько триггеров (старт системы и
//  /или время по часам) — Планировщик сам объединяет их через ИЛИ: любой
//  сработавший триггер запускает задачу, отдельных задач под каждое условие
//  создавать не нужно. "Бесконечный перезапуск при падении" — это отдельная
//  настройка RestartOnFailure в <Settings>, а не триггер: Планировщик
//  перезапускает задачу, если процесс завершился (неважно, как), через
//  заданный интервал, и переарминг счётчика повторов происходит при каждом
//  новом срабатывании триггера (например, на следующем старте системы).
//  MultipleInstancesPolicy=IgnoreNew — защита от дублирования процессов на
//  уровне самого Планировщика (вдобавок к уже имеющейся защите в egress.go
//  /tunnel.go).
//
//  Регистрация идёт через schtasks.exe /Create /XML — так же, как делает
//  графический Task Scheduler: это не требует COM-биндингов и работает на
//  всех версиях Windows, которые поддерживает проект (Vista/Server 2008R2+,
//  включая Windows 7/2012).
// ═══════════════════════════════════════════════════════════════════════

const restartOnFailureMaxCount = 999 // максимум, который принимает схема Планировщика

// installScheduledTask регистрирует задачу Планировщика, указывающую на
// ТЕКУЩИЙ exe, с триггерами и настройками, заданными через -- флаги
// (--on-start, --at-time, --retry-minutes, --task-name, --task-desc).
// Требует хотя бы один триггер (--on-start и/или --at-time) — иначе задача
// никогда бы не запускалась сама, и это почти наверняка не то, что хотел
// пользователь.
func installScheduledTask(args parsedArgs) error {
	if !args.OnStart && len(args.AtTimes) == 0 {
		return fmt.Errorf("нужен хотя бы один триггер: --on-start и/или --at-time ЧЧ:ММ")
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("не могу определить путь к exe: %w", err)
	}
	absConfigPath, err := resolveAbsConfigPath(args, exePath)
	if err != nil {
		return err
	}

	taskName := taskNameOrDefault(args.TaskName)
	taskDesc := args.TaskDesc
	if taskDesc == "" {
		taskDesc = defaultTaskDesc
	}

	xmlDoc, err := buildTaskXML(taskXMLParams{
		Description:  taskDesc,
		ExePath:      exePath,
		Args:         serviceCommandArgs(absConfigPath, args.Log),
		WorkDir:      filepath.Dir(absConfigPath),
		OnStart:      args.OnStart,
		AtTimes:      args.AtTimes,
		RetryMinutes: args.RetryMinutes,
	})
	if err != nil {
		return fmt.Errorf("не могу собрать XML задачи: %w", err)
	}

	tmpFile, err := os.CreateTemp("", "winssh-tunnel-task-*.xml")
	if err != nil {
		return fmt.Errorf("не могу создать временный файл: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	// schtasks.exe ждёт XML в UTF-16LE с BOM (как Task Scheduler Export) —
	// без этого русский текст в Description иногда превращается в "кракозябры"
	// или задача вовсе не создаётся.
	if _, err := tmpFile.Write(utf16LEWithBOM(xmlDoc)); err != nil {
		tmpFile.Close()
		return fmt.Errorf("не могу записать XML: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("не могу закрыть временный файл: %w", err)
	}

	out, err := exec.Command("schtasks", "/Create", "/TN", taskName, "/XML", tmpPath, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Create: %w\n%s", err, strings.TrimSpace(string(out)))
	}

	fmt.Printf("Задача Планировщика зарегистрирована:\n")
	fmt.Printf("  Имя задачи:    %s\n", taskName)
	fmt.Printf("  Описание:      %s\n", taskDesc)
	fmt.Printf("  Конфиг:        %s\n", absConfigPath)
	triggers := []string{}
	if args.OnStart {
		triggers = append(triggers, "при старте системы")
	}
	for _, t := range args.AtTimes {
		triggers = append(triggers, fmt.Sprintf("ежедневно в %s", t))
	}
	fmt.Printf("  Триггеры (ИЛИ): %s\n", strings.Join(triggers, "; "))
	if args.RetryMinutes > 0 {
		fmt.Printf("  Перезапуск при падении: каждые %d мин.\n", args.RetryMinutes)
	}
	fmt.Printf("  Защита от дублей: включена (MultipleInstancesPolicy=IgnoreNew)\n")
	if args.Log {
		fmt.Printf("  Логи на диск:  включены (--log)\n")
	} else {
		fmt.Printf("  Логи на диск:  выключены (без --log ничего не пишется)\n")
	}
	return nil
}

// uninstallScheduledTask удаляет задачу Планировщика по имени.
func uninstallScheduledTask(taskName string) error {
	out, err := exec.Command("schtasks", "/Delete", "/TN", taskName, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Delete: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	fmt.Printf("Задача Планировщика %q удалена.\n", taskName)
	return nil
}

type taskXMLParams struct {
	Description  string
	ExePath      string
	Args         []string
	WorkDir      string
	OnStart      bool
	AtTimes      []string // "ЧЧ:ММ", ежедневно
	RetryMinutes int
}

// buildTaskXML собирает Task Scheduler XML (схема 1.2) вручную строкой, а не
// через encoding/xml.Marshal: у Триггеров/Actions в этой схеме разные типы
// элементов внутри одного родителя (choice), что неудобно описывать
// Go-структурами, а ручная сборка с явным xml.EscapeText для всех
// пользовательских строк (Description/пути/аргументы) даёт тот же результат
// проще и предсказуемее.
func buildTaskXML(p taskXMLParams) (string, error) {
	var triggers strings.Builder
	if p.OnStart {
		triggers.WriteString("    <BootTrigger>\n      <Enabled>true</Enabled>\n    </BootTrigger>\n")
	}
	for _, hhmm := range p.AtTimes {
		trig, err := calendarTriggerXML(hhmm)
		if err != nil {
			return "", err
		}
		triggers.WriteString(trig)
	}

	restartBlock := ""
	if p.RetryMinutes > 0 {
		restartBlock = fmt.Sprintf(
			"    <RestartOnFailure>\n      <Interval>PT%dM</Interval>\n      <Count>%d</Count>\n    </RestartOnFailure>\n",
			p.RetryMinutes, restartOnFailureMaxCount)
	}

	argLine, err := xmlEscape(quoteArgs(p.Args))
	if err != nil {
		return "", err
	}
	exePathEsc, err := xmlEscape(p.ExePath)
	if err != nil {
		return "", err
	}
	workDirEsc, err := xmlEscape(p.WorkDir)
	if err != nil {
		return "", err
	}
	descEsc, err := xmlEscape(p.Description)
	if err != nil {
		return "", err
	}

	doc := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>` + descEsc + `</Description>
  </RegistrationInfo>
  <Triggers>
` + triggers.String() + `  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
` + restartBlock + `  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + exePathEsc + `</Command>
      <Arguments>` + argLine + `</Arguments>
      <WorkingDirectory>` + workDirEsc + `</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`
	return doc, nil
}

// calendarTriggerXML строит ежедневный триггер "по времени" (ЧЧ:ММ,
// 24-часовой формат). StartBoundary = сегодняшняя дата с указанным временем
// — для ежедневного повтора важно только время суток, ScheduleByDay с
// DaysInterval=1 задаёт сам повтор.
func calendarTriggerXML(hhmm string) (string, error) {
	t, err := time.Parse("15:04", hhmm)
	if err != nil {
		return "", fmt.Errorf("неверный формат времени %q у --at-time (ожидается ЧЧ:ММ, например 09:30): %w", hhmm, err)
	}
	now := time.Now()
	start := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, time.Local)
	return fmt.Sprintf(
		"    <CalendarTrigger>\n      <StartBoundary>%s</StartBoundary>\n      <Enabled>true</Enabled>\n      <ScheduleByDay>\n        <DaysInterval>1</DaysInterval>\n      </ScheduleByDay>\n    </CalendarTrigger>\n",
		start.Format("2006-01-02T15:04:05"),
	), nil
}

// quoteArgs склеивает аргументы в одну строку командной строки, оборачивая
// в кавычки те, что содержат пробелы (пути вроде "C:\Program Files\...").
func quoteArgs(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t") {
			parts[i] = `"` + a + `"`
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

func xmlEscape(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// utf16LEWithBOM кодирует XML-документ в UTF-16LE с BOM — формат, которого
// ждёт schtasks.exe /XML (так же сохраняет файлы графический Task
// Scheduler при экспорте).
func utf16LEWithBOM(s string) []byte {
	runes := []rune(s)
	buf := make([]byte, 0, 2+len(runes)*2)
	buf = append(buf, 0xFF, 0xFE) // BOM
	for _, r := range runes {
		if r > 0xFFFF {
			// Суррогатная пара — в XML-документе такие символы не встречаются
			// (только ASCII-разметка и кириллица из Description), но на
			// всякий случай обрабатываем корректно.
			r -= 0x10000
			hi := 0xD800 + (r >> 10)
			lo := 0xDC00 + (r & 0x3FF)
			buf = append(buf, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
			continue
		}
		buf = append(buf, byte(r), byte(r>>8))
	}
	return buf
}
