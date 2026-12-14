//go:build windows

package desktop

import (
	"syscall"
	"unsafe"
)

var (
	modGDI32             = syscall.NewLazyDLL("gdi32.dll")
	procCreateBitmap     = modGDI32.NewProc("CreateBitmap")
	procDeleteObject     = modGDI32.NewProc("DeleteObject")
	modUser32            = syscall.NewLazyDLL("user32.dll")
	procCreateIconIndir  = modUser32.NewProc("CreateIconIndirect")
	procDestroyIcon      = modUser32.NewProc("DestroyIcon")
)

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

// createAppIcon generates a crisp 32x32 32-bit BGRA rounded badge icon with "LS" monogram in memory.
func createAppIcon() uintptr {
	const size = 32
	colorBits := make([]byte, size*size*4)
	maskBits := make([]byte, (size/8)*size)

	// 5x7 glyphs for 'L' and 'S'
	glyphL := [7]uint8{
		0b10000,
		0b10000,
		0b10000,
		0b10000,
		0b10000,
		0b10000,
		0b11111,
	}
	glyphS := [7]uint8{
		0b01111,
		0b10000,
		0b10000,
		0b01110,
		0b00001,
		0b00001,
		0b11110,
	}

	isWhiteGlyph := func(x, y int) bool {
		// Center two 10x14 (2x scaled 5x7) glyphs inside 32x32:
		// L at x=[5..14], y=[9..22]; S at x=[17..26], y=[9..22]
		if y < 9 || y >= 23 {
			return false
		}
		gy := (y - 9) / 2
		if x >= 5 && x < 15 {
			gx := (x - 5) / 2
			return (glyphL[gy]>>(4-gx))&1 == 1
		}
		if x >= 17 && x < 27 {
			gx := (x - 17) / 2
			return (glyphS[gy]>>(4-gx))&1 == 1
		}
		return false
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			// Rounded square mask (radius ~6)
			dx := 0
			dy := 0
			if x < 5 {
				dx = 5 - x
			} else if x > 26 {
				dx = x - 26
			}
			if y < 5 {
				dy = 5 - y
			} else if y > 26 {
				dy = y - 26
			}
			inside := dx*dx+dy*dy <= 30

			idx := (y*size + x) * 4
			if !inside {
				// Transparent pixel: alpha=0, mask bit=1
				maskByte := y*(size/8) + (x / 8)
				maskBits[maskByte] |= 1 << (7 - (x % 8))
				continue
			}

			if isWhiteGlyph(x, y) {
				colorBits[idx+0] = 255 // B
				colorBits[idx+1] = 255 // G
				colorBits[idx+2] = 255 // R
				colorBits[idx+3] = 255 // A
			} else {
				// Smooth blue -> cyan diagonal gradient
				t := float64(x+y) / float64(2*(size-1))
				b := uint8(246 - t*34)
				g := uint8(130 + t*52)
				r := uint8(59 - t*53)
				colorBits[idx+0] = b
				colorBits[idx+1] = g
				colorBits[idx+2] = r
				colorBits[idx+3] = 255
			}
		}
	}

	hbmColor, _, _ := procCreateBitmap.Call(size, size, 1, 32, uintptr(unsafe.Pointer(&colorBits[0])))
	hbmMask, _, _ := procCreateBitmap.Call(size, size, 1, 1, uintptr(unsafe.Pointer(&maskBits[0])))
	if hbmColor == 0 || hbmMask == 0 {
		if hbmColor != 0 {
			_, _, _ = procDeleteObject.Call(hbmColor)
		}
		if hbmMask != 0 {
			_, _, _ = procDeleteObject.Call(hbmMask)
		}
		return 0
	}

	ii := iconInfo{
		FIcon:    1,
		HbmMask:  hbmMask,
		HbmColor: hbmColor,
	}
	hIcon, _, _ := procCreateIconIndir.Call(uintptr(unsafe.Pointer(&ii)))
	_, _, _ = procDeleteObject.Call(hbmColor)
	_, _, _ = procDeleteObject.Call(hbmMask)
	return hIcon
}

func destroyAppIcon(hIcon uintptr) {
	if hIcon != 0 {
		_, _, _ = procDestroyIcon.Call(hIcon)
	}
}
