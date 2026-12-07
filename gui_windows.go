package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type finderTheme struct {
	fyne.Theme
	font fyne.Resource
}

func (t finderTheme) Font(style fyne.TextStyle) fyne.Resource {
	if !style.Monospace {
		return t.font
	}
	return t.Theme.Font(style)
}

func main() {
	a := app.NewWithID("local.ubuntu-ip-finder")
	if font, err := fyne.LoadResourceFromPath(filepath.Join(os.Getenv("SystemRoot"), "Fonts", "simhei.ttf")); err == nil {
		a.Settings().SetTheme(finderTheme{Theme: theme.DefaultTheme(), font: font})
	}
	w := a.NewWindow("Ubuntu IP Finder")
	keyTypes := []string{"ED25519", "RSA", "P-256", "P-384", "P-521"}
	keys := widget.NewSelect(keyTypes, nil)
	keys.SetSelected(keyTypes[0])
	networks := widget.NewMultiLineEntry()
	networks.SetMinRowsVisible(3)
	networks.SetPlaceHolder("192.168.76.0/24，每行一项")
	fingerprint := widget.NewEntry()
	fingerprint.SetPlaceHolder("SHA256:…")
	lastIP := widget.NewEntry()
	port, workers, timeout := widget.NewEntry(), widget.NewEntry(), widget.NewEntry()
	port.SetText("22")
	workers.SetText("16")
	timeout.SetText("3000")
	findAll := widget.NewCheck("继续查找所有匹配 IP", nil)
	progress := widget.NewProgressBar()
	status := widget.NewLabel("输入可访问的内网地址范围和目标主机指纹。")
	log := widget.NewLabel("")
	var matches []string
	var cancel context.CancelFunc
	var closing bool
	selected := -1
	results := widget.NewList(func() int { return len(matches) }, func() fyne.CanvasObject {
		return widget.NewLabel("")
	}, func(i widget.ListItemID, item fyne.CanvasObject) {
		item.(*widget.Label).SetText(matches[i])
	})
	copyIP := widget.NewButton("复制所选 IP", func() {
		if selected >= 0 && selected < len(matches) {
			w.Clipboard().SetContent(matches[selected])
		}
	})
	copyIP.Disable()
	results.OnSelected = func(i widget.ListItemID) {
		selected = i
		copyIP.Enable()
	}
	results.OnUnselected = func(widget.ListItemID) {
		selected = -1
		copyIP.Disable()
	}
	saved, loadErr := readFingerprintConfig()
	if loadErr == nil && saved.Fingerprint != "" {
		fingerprint.SetText(saved.Fingerprint)
		keys.SetSelected(saved.KeyType)
	}
	currentFingerprint := func() fingerprintConfig {
		return fingerprintConfig{Fingerprint: strings.TrimSpace(fingerprint.Text), KeyType: keys.Selected}
	}
	save := func(cfg fingerprintConfig) error {
		if cfg == saved {
			return nil
		}
		if err := writeFingerprintConfig(cfg); err != nil {
			return fmt.Errorf("无法保存 SSH 主机指纹：%w", err)
		}
		saved = cfg
		return nil
	}
	start := widget.NewButton("查找", nil)
	stop := widget.NewButton("停止", func() {
		if cancel != nil {
			cancel()
		}
	})
	stop.Disable()
	setRunning := func(running bool) {
		for _, ctl := range []fyne.Disableable{networks, fingerprint, keys, lastIP, port, workers, timeout, findAll, start} {
			if running {
				ctl.Disable()
			} else {
				ctl.Enable()
			}
		}
		if running {
			stop.Enable()
		} else {
			stop.Disable()
		}
	}
	start.OnTapped = func() {
		addresses, err := parseAddresses(networks.Text)
		if err != nil {
			dialog.ShowError(err, w)
			return
		}
		identity := currentFingerprint()
		if !validFingerprint(identity.Fingerprint) || !slices.Contains(keyTypes, identity.KeyType) {
			dialog.ShowError(fmt.Errorf("请输入完整的可信 SSH 主机指纹并选择对应密钥类型"), w)
			return
		}
		p, pErr := strconv.Atoi(strings.TrimSpace(port.Text))
		n, nErr := strconv.Atoi(strings.TrimSpace(workers.Text))
		ms, msErr := strconv.Atoi(strings.TrimSpace(timeout.Text))
		if pErr != nil || nErr != nil || msErr != nil || p < 1 || p > 65535 || n < 1 || n > 64 || ms < 100 || ms > 60000 {
			dialog.ShowError(fmt.Errorf("端口范围为 1–65535，并发数为 1–64，超时为 100–60000 ms"), w)
			return
		}
		previous := strings.TrimSpace(lastIP.Text)
		if previous != "" {
			if _, err := ipv4Number(previous); err != nil {
				dialog.ShowError(err, w)
				return
			}
		}
		if err := save(identity); err != nil {
			dialog.ShowError(err, w)
		}
		cfg := settings{Port: p, Workers: n, TimeoutMS: ms, StopOnMatch: !findAll.Checked, PreferLastIP: previous != ""}
		target := device{KeyType: identity.KeyType, Fingerprint: identity.Fingerprint, LastIP: previous}
		results.UnselectAll()
		selected, matches = -1, nil
		copyIP.Disable()
		results.Refresh()
		log.SetText("")
		progress.Max = float64(len(addresses))
		progress.SetValue(0)
		status.SetText("正在查找…")
		setRunning(true)
		ctx, finish := context.WithCancel(context.Background())
		cancel = finish
		output := make(chan probeResult, n)
		go scan(ctx, addresses, cfg, target, output)
		go watchScan(ctx, output, len(addresses), func(snapshot scanSnapshot) {
			fyne.Do(func() {
				if closing {
					return
				}
				progress.SetValue(float64(snapshot.completed))
				status.SetText(snapshot.status)
				log.SetText(snapshot.log)
				if len(snapshot.matches) > len(matches) {
					matches = snapshot.matches
					results.Refresh()
					if selected < 0 {
						results.Select(0)
					}
				}
				if snapshot.done {
					finish()
					cancel = nil
					setRunning(false)
					if len(matches) == 1 {
						lastIP.SetText(matches[0])
					}
				}
			})
		})
	}
	w.SetCloseIntercept(func() {
		identity := currentFingerprint()
		if validFingerprint(identity.Fingerprint) && slices.Contains(keyTypes, identity.KeyType) {
			if err := save(identity); err != nil {
				dialog.ShowConfirm("无法保存 SSH 主机指纹", err.Error()+"\n仍要关闭窗口吗？", func(ok bool) {
					if ok {
						w.SetCloseIntercept(nil)
						w.Close()
					}
				}, w)
				return
			}
		}
		w.SetCloseIntercept(nil)
		w.Close()
	})
	w.SetOnClosed(func() {
		closing = true
		if cancel != nil {
			cancel()
		}
	})
	form := widget.NewForm(
		widget.NewFormItem("IPv4 范围（每行一项）", networks),
		widget.NewFormItem("可信 SSH 主机指纹", fingerprint),
		widget.NewFormItem("密钥类型", keys),
		widget.NewFormItem("历史 IP（可选）", lastIP),
		widget.NewFormItem("端口 / 并发 / 超时 (ms)", container.NewGridWithColumns(3, port, workers, timeout)),
	)
	top := container.NewVBox(form, container.NewHBox(findAll, start, stop), progress, status)
	matchPane := container.NewBorder(widget.NewLabel("匹配 IP"), copyIP, nil, nil, results)
	logPane := container.NewBorder(widget.NewLabel("探测记录（最近 200 条）"), nil, nil, nil, container.NewScroll(log))
	split := container.NewVSplit(matchPane, logPane)
	split.Offset = 0.46
	w.SetContent(container.NewPadded(container.NewBorder(top, nil, nil, nil, split)))
	w.Resize(fyne.NewSize(850, 650))
	if loadErr != nil {
		dialog.ShowError(fmt.Errorf("无法读取 SSH 主机指纹：%w", loadErr), w)
	}
	w.ShowAndRun()
}

type scanSnapshot struct {
	completed int
	matches   []string
	status    string
	log       string
	done      bool
}

func watchScan(ctx context.Context, output <-chan probeResult, total int, update func(scanSnapshot)) {
	started := time.Now()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	var completed, responses int
	var matches, lines []string
	publish := func(done bool) {
		state := "正在查找"
		if done {
			switch {
			case ctx.Err() != nil:
				state = "已取消"
			case len(matches) > 1:
				state = "多个 IP 使用同一指纹"
			case len(matches) == 1:
				state = "已找到"
			default:
				state = "未找到匹配项"
			}
		}
		update(scanSnapshot{
			completed: completed, matches: slices.Clone(matches), done: done,
			status: fmt.Sprintf("%s   %d/%d   SSH 响应 %d   匹配 %d   耗时 %s",
				state, completed, total, responses, len(matches), time.Since(started).Truncate(time.Second)),
			log: strings.Join(lines, "\n"),
		})
	}
	for {
		select {
		case result, ok := <-output:
			if !ok {
				publish(true)
				return
			}
			completed++
			if result.Fingerprint != "" {
				responses++
			}
			if result.Status == "匹配" {
				matches = append(matches, result.IP)
			}
			if len(lines) == 200 {
				lines = lines[1:]
			}
			lines = append(lines, result.IP+"   "+result.Status)
		case <-ticker.C:
			publish(false)
		}
	}
}
