//go:build windows

package cli

import (
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The approval window on Windows: a small native window made with user32
// calls (no cgo, no other program), with the request in a read-only text
// box, an optional hidden field for an authenticator code, and the buttons
// Deny and "Allow once". It stays on top, and closes itself after 120
// seconds with no answer, as the macOS and Linux windows do.

var (
	user32                   = windows.NewLazySystemDLL("user32.dll")
	gdi32                    = windows.NewLazySystemDLL("gdi32.dll")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procIsDialogMessageW     = user32.NewProc("IsDialogMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procSendMessageW         = user32.NewProc("SendMessageW")
	procSetTimer             = user32.NewProc("SetTimer")
	procGetWindowTextW       = user32.NewProc("GetWindowTextW")
	procGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	procSetForegroundWin     = user32.NewProc("SetForegroundWindow")
	procShowWindow           = user32.NewProc("ShowWindow")
	procSetFocus             = user32.NewProc("SetFocus")
	procLoadCursorW          = user32.NewProc("LoadCursorW")
	procGetStockObject       = gdi32.NewProc("GetStockObject")
	procCreateFontW          = gdi32.NewProc("CreateFontW")
	procDeleteObject         = gdi32.NewProc("DeleteObject")
	procInputSource          = user32.NewProc("GetCurrentInputMessageSource")
	procGetScrollInfo        = user32.NewProc("GetScrollInfo")
	procEnableWindow         = user32.NewProc("EnableWindow")
	procKillTimer            = user32.NewProc("KillTimer")
	procGetLastInputInfo     = user32.NewProc("GetLastInputInfo")
	procGetClientRect        = user32.NewProc("GetClientRect")
	procGetWindowTextLengthW = user32.NewProc("GetWindowTextLengthW")
	procGetTickCount         = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount")
)

const (
	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsTabStop      = 0x00010000
	wsBorder       = 0x00800000
	wsExTopmost    = 0x00000008
	wsExDlgModal   = 0x00000001
	esMultiline    = 0x0004
	esReadOnly     = 0x0800
	esPassword     = 0x0020
	esAutoHScroll  = 0x0080
	wsVScroll      = 0x00200000
	wsDisabled     = 0x08000000
	enVScroll      = 0x0602 // an edit box scrolled by its bar or the wheel
	sbVert         = 1
	sifAll         = 0x17
	emPosFromChar  = 0x00D6
	bmSetStyle     = 0x00F4
	seenTimer      = 2      // reads the script box's scroll bar: keys scroll it too
	ssNoPrefix     = 0x0080 // a "&" in the text shows as itself
	bsPushButton   = 0x0000
	bsDefPush      = 0x0001
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmSetFont      = 0x0030
	wmCommand      = 0x0111
	wmTimer        = 0x0113
	smCxScreen     = 0
	smCyScreen     = 1
	idAllow        = 1
	idDeny         = 2 // IDCANCEL: Esc presses it
	idCode         = 3
	defaultGUIFont = 17
	swShow         = 5
	idcArrow       = 32512
	colorBtnFace   = 15 // a dialog's own grey, as the labels draw on
)

type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   windows.Handle
	icon       windows.Handle
	cursor     windows.Handle
	background windows.Handle
	menuName   *uint16
	className  *uint16
	iconSm     windows.Handle
}

type winMsg struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

// The window's one answer; only one approval window is open at a time.
var (
	winMu       sync.Mutex
	winOnce     sync.Once
	winClass    *uint16
	winRegErr   error
	winAnswer   int // idAllow, idDeny, or 0 when it gave up
	winCodeEdit uintptr
	winAllowBtn uintptr
	winCode     string
	winScript   uintptr // the script box that scrolls; 0 when it all shows
	winSeen     bool    // the script box has shown its last line
	winShown    uint32  // the tick the window showed at (GetLastInputInfo's clock)
	winDenyBtn  uintptr
)

// imoHardware is INPUT_MESSAGE_SOURCE's origin for a real keyboard or
// mouse; a message posted by another program has none, and SendInput
// marks its events as injected.
const imoHardware = 1

// pressedByPerson says whether the click being handled came from a real
// keyboard or mouse. Another program can post "Allow" to this window
// (PostMessage) or fake a click (SendInput); neither counts.
func pressedByPerson(lParam uintptr) bool {
	if lParam == 0 || lParam != winAllowBtn || procInputSource.Find() != nil {
		return false
	}
	var src struct{ deviceType, originID uint32 }
	r, _, _ := procInputSource.Call(uintptr(unsafe.Pointer(&src)))
	return r != 0 && src.originID == imoHardware
}

func wndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCommand:
		if lParam != 0 && lParam == winScript && wParam>>16 == enVScroll {
			checkScriptSeen(hwnd)
		}
		switch id := wParam & 0xffff; id {
		case idAllow, idDeny:
			if id == idAllow && (!winSeen || !pressedByPerson(lParam)) {
				return 0 // not read to the end, or not a person: the window stays open
			}
			winAnswer = int(id)
			if id == idAllow && winCodeEdit != 0 {
				buf := make([]uint16, 64)
				n, _, _ := procGetWindowTextW.Call(winCodeEdit, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
				winCode = windows.UTF16ToString(buf[:n])
			}
			procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmTimer:
		if wParam == seenTimer {
			checkScriptSeen(hwnd)
			return 0
		}
		winAnswer = 0 // gave up
		procDestroyWindow.Call(hwnd)
		return 0
	case wmClose:
		winAnswer = idDeny
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

// checkScriptSeen turns "Allow once" on, and stops looking, once the
// script box has shown its last line (winScrolledToEnd, or where its last
// character is when the scroll bar has no page size) after keyboard or
// mouse input since the window showed (winPersonScrolled), as the macOS
// window does. With a code field Allow then becomes the default button.
func checkScriptSeen(hwnd uintptr) {
	if winSeen || winScript == 0 {
		return
	}
	var si struct {
		size, mask    uint32
		min, max      int32
		page          uint32
		pos, trackPos int32
	}
	si.size, si.mask = uint32(unsafe.Sizeof(si)), sifAll
	if r, _, _ := procGetScrollInfo.Call(winScript, sbVert, uintptr(unsafe.Pointer(&si))); r == 0 {
		return
	}
	atEnd := winScrolledToEnd(int(si.min), int(si.max), int(si.page), int(si.pos))
	if !atEnd && si.page == 0 {
		n, _, _ := procGetWindowTextLengthW.Call(winScript)
		pos, _, _ := procSendMessageW.Call(winScript, emPosFromChar, max(n, 1)-1, 0)
		var rc struct{ left, top, right, bottom int32 }
		procGetClientRect.Call(winScript, uintptr(unsafe.Pointer(&rc)))
		atEnd = int32(pos) != -1 && winLastCharShown(int(int16(pos>>16)), int(rc.bottom))
	}
	in := struct{ size, time uint32 }{size: 8}
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&in))); r == 0 || !atEnd || !winPersonScrolled(in.time, winShown) {
		return
	}
	winSeen = true
	procEnableWindow.Call(winAllowBtn, 1)
	if _, def := winButtons(true, true, winCodeEdit != 0); def {
		procSendMessageW.Call(winDenyBtn, bmSetStyle, bsPushButton, 1)
		procSendMessageW.Call(winAllowBtn, bmSetStyle, bsDefPush, 1)
	}
	procKillTimer.Call(hwnd, seenTimer)
}

// interactiveDesktop says whether this process can show a window to a
// person: session 0 is where services run, with no one to see it.
func interactiveDesktop() bool {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil || sid == 0 {
		return false
	}
	return user32.Load() == nil && procCreateWindowExW.Find() == nil
}

// winFont is face at 9 pt (12 px), normal or bold; fallback when it
// cannot be made. Segoe UI draws "--" as two hyphens, which the stock GUI
// font ran together into a dash.
func winFont(face string, bold bool, fallback uintptr) uintptr {
	f16, _ := windows.UTF16PtrFromString(face)
	weight := uintptr(400)
	if bold {
		weight = 700
	}
	height := int32(-12)
	f, _, _ := procCreateFontW.Call(uintptr(int64(height)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(f16)))
	if f == 0 {
		return fallback
	}
	return f
}

// approvalWindow shows the window; see askOnScreen. withCode adds the
// hidden field for an authenticator code.
func approvalWindow(v approvalView, withCode bool) (code string, allowed, gaveUp, shown bool) {
	if !interactiveDesktop() {
		return "", false, false, false
	}
	winMu.Lock()
	defer winMu.Unlock()
	runtime.LockOSThread() // a window and its messages belong to one thread
	defer runtime.UnlockOSThread()

	var inst windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &inst); err != nil {
		return "", false, false, false
	}
	winOnce.Do(func() {
		winClass, _ = windows.UTF16PtrFromString("komandoApproval")
		cur, _, _ := procLoadCursorW.Call(0, idcArrow)
		wc := wndClassEx{wndProc: syscall.NewCallback(wndProc), instance: inst, className: winClass,
			cursor: windows.Handle(cur), background: windows.Handle(colorBtnFace + 1)}
		wc.size = uint32(unsafe.Sizeof(wc))
		if r, _, e := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			winRegErr = e
		}
	})
	if winRegErr != nil {
		return "", false, false, false
	}
	winAnswer, winCode, winCodeEdit, winAllowBtn, winScript = idDeny, "", 0, 0, 0
	const pad, btnW, btnH, codeH = winPad, 110, 28, 24

	sw, _, _ := procGetSystemMetrics.Call(smCxScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCyScreen)
	extra := btnH + pad + 40 // 40: the title bar and borders
	if withCode {
		extra += codeH + pad
	}
	l := winLayoutFor(v).fit(int(sh) - 60 - extra)
	h := l.height + extra
	words := wordsFor(v.Lang)
	title, _ := windows.UTF16PtrFromString(words.panel)
	hwnd, _, _ := procCreateWindowExW.Call(wsExTopmost|wsExDlgModal, uintptr(unsafe.Pointer(winClass)), uintptr(unsafe.Pointer(title)),
		wsOverlapped|wsCaption|wsSysMenu, (sw-winW)/2, (sh-uintptr(h))/2, winW, uintptr(h), 0, 0, uintptr(inst), 0)
	if hwnd == 0 {
		return "", false, false, false
	}
	stock, _, _ := procGetStockObject.Call(defaultGUIFont)
	font, bold := winFont("Segoe UI", false, stock), winFont("Segoe UI", true, stock)
	for _, f := range []uintptr{font, bold} {
		if f != stock {
			defer procDeleteObject.Call(f)
		}
	}
	child := func(class, label string, style, f uintptr, x, y, cw, ch int, id uintptr) uintptr {
		c, _ := windows.UTF16PtrFromString(class)
		lb, _ := windows.UTF16PtrFromString(crlf(label))
		hw, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(lb)),
			wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(cw), uintptr(ch), hwnd, id, uintptr(inst), 0)
		procSendMessageW.Call(hw, wmSetFont, f, 1)
		return hw
	}
	y := winContent(v, l, child, font, bold)
	if withCode {
		winCodeEdit = child("EDIT", "", esPassword|esAutoHScroll|wsBorder|wsTabStop, font, pad, y, winInner, codeH, idCode)
		y += codeH + pad
	}
	allowStyle, denyStyle := winButtonStyles(withCode)
	winDenyBtn = child("BUTTON", words.deny, denyStyle|wsTabStop, font, pad+winInner-2*btnW-pad, y, btnW, btnH, idDeny)
	winAllowBtn = child("BUTTON", words.allow, allowStyle|wsTabStop, font, pad+winInner-btnW, y, btnW, btnH, idAllow)

	procShowWindow.Call(hwnd, swShow)
	procSetForegroundWin.Call(hwnd)
	if winCodeEdit != 0 {
		procSetFocus.Call(winCodeEdit)
	} else {
		procSetFocus.Call(winDenyBtn)
	}
	procSetTimer.Call(hwnd, 1, uintptr(windowGiveUp.Milliseconds()), 0)
	if !winSeen {
		procSetTimer.Call(hwnd, seenTimer, 200, 0)
	}

	var m winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if d, _, _ := procIsDialogMessageW.Call(hwnd, uintptr(unsafe.Pointer(&m))); d != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	code = strings.TrimSpace(winCode)
	winCode = ""
	return code, winAnswer == idAllow, winAnswer == 0, true
}

// winButtonStyles are the styles of "Allow once" and Deny (winButtons): a
// script longer than its box keeps Allow off until its last line shows
// (checkScriptSeen); with a code field Allow is the default once on.
func winButtonStyles(withCode bool) (allow, deny uintptr) {
	winSeen, winShown = winScript == 0, winTick()
	on, def := winButtons(winScript != 0, winSeen, withCode)
	allow, deny = bsPushButton, bsDefPush
	if def {
		allow, deny = bsDefPush, bsPushButton
	}
	if !on {
		allow |= wsDisabled
	}
	return allow, deny
}

// winTick is GetTickCount, the clock GetLastInputInfo reads.
func winTick() uint32 {
	t, _, _ := procGetTickCount.Call()
	return uint32(t)
}

// winChild makes a child control: class, text, style, font, x, y, w, h, id.
type winChild func(class, label string, style, f uintptr, x, y, cw, ch int, id uintptr) uintptr

// winContent draws the title and the text under it, and returns where
// the code field and the buttons start.
func winContent(v approvalView, l winLayout, child winChild, font, bold uintptr) int {
	child("STATIC", v.title(), ssNoPrefix, bold, winPad, winPad, winInner, l.titleH, 0)
	y := winPad + l.titleH + winPad/2
	if l.scroll {
		// taller than the screen: every line stays in the dialog, in a
		// read-only text box that scrolls down
		winScript = child("EDIT", v.details(), esMultiline|esReadOnly|wsVScroll|wsTabStop, font, winPad, y, winInner, l.textH, 0)
	} else {
		child("STATIC", v.details(), ssNoPrefix, font, winPad, y, winInner, l.textH, 0)
	}
	return y + l.textH + winPad
}

// crlf is s with Windows line ends, which an edit control needs.
func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// holdWindowFile closes f at once, as before: kdialog runs on Linux and
// BSD only, and on Windows no other handle may write the file
// (rundir.Create), which goes with its handle.
func holdWindowFile(f *os.File, _ string) (show string, extra []*os.File, check func() error, done func(), err error) {
	if err := f.Close(); err != nil {
		return "", nil, nil, nil, err
	}
	return f.Name(), nil, func() error { return nil }, func() {}, nil
}
