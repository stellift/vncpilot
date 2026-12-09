package main

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

var namedKeys = map[string]uint32{
	"backspace": 0xff08, "bsp": 0xff08,
	"tab":   0xff09,
	"enter": 0xff0d, "return": 0xff0d,
	"esc": 0xff1b, "escape": 0xff1b,
	"delete": 0xffff, "del": 0xffff,
	"home": 0xff50, "end": 0xff57,
	"left": 0xff51, "up": 0xff52, "right": 0xff53, "down": 0xff54,
	"pgup": 0xff55, "pageup": 0xff55,
	"pgdn": 0xff56, "pagedown": 0xff56,
	"insert": 0xff63, "ins": 0xff63,
	"space": 0x20, "minus": 0x2d,
	"shift": 0xffe1, "lshift": 0xffe1, "rshift": 0xffe2,
	"ctrl": 0xffe3, "lctrl": 0xffe3, "rctrl": 0xffe4,
	"meta": 0xffe7,
	"alt":  0xffe9, "lalt": 0xffe9, "ralt": 0xffea, "altgr": 0xfe03,
	"super": 0xffeb, "lsuper": 0xffeb, "rsuper": 0xffec,
}

func init() {
	for i := 1; i <= 12; i++ {
		namedKeys[fmt.Sprintf("f%d", i)] = 0xffbe + uint32(i-1)
	}
}

func runeKeysym(r rune) uint32 {
	switch {
	case r == '\n':
		return 0xff0d
	case r == '\t':
		return 0xff09
	case r >= 0x20 && r <= 0x7e, r >= 0xa0 && r <= 0xff:
		return uint32(r)
	default:
		return 0x01000000 | uint32(r)
	}
}

func parseKey(name string) (uint32, error) {
	if sym, ok := namedKeys[strings.ToLower(name)]; ok {
		return sym, nil
	}
	if utf8.RuneCountInString(name) == 1 {
		r, _ := utf8.DecodeRuneInString(name)
		return runeKeysym(r), nil
	}
	return 0, fmt.Errorf("unknown key %q", name)
}

func parseCombo(combo string) ([]uint32, error) {
	parts := strings.Split(combo, "-")
	if strings.HasSuffix(combo, "--") {
		parts = append(parts[:len(parts)-2], "-")
	}
	syms := make([]uint32, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("invalid key combo %q", combo)
		}
		sym, err := parseKey(p)
		if err != nil {
			return nil, err
		}
		syms = append(syms, sym)
	}
	return syms, nil
}
