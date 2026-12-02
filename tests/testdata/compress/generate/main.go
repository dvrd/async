package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func write(root, name string, data []byte) {
	check(os.WriteFile(filepath.Join(root, name), data, 0644))
}

func writeJSON(root, name, indent string, value any) {
	data, err := json.MarshalIndent(value, "", indent)
	check(err)
	write(root, name, append(data, '\n'))
}

type bitWriter struct {
	data  []byte
	count int
}

func (w *bitWriter) put(value, width int) {
	for i := 0; i < width; i++ {
		if w.count%8 == 0 {
			w.data = append(w.data, 0)
		}
		w.data[w.count/8] |= byte(value>>i&1) << (w.count % 8)
		w.count++
	}
}

func (w *bitWriter) code(value, width int) {
	for i := width - 1; i >= 0; i-- {
		w.put(value>>i, 1)
	}
}

func (w *bitWriter) symbol(s int) {
	switch {
	case s <= 143:
		w.code(0x30+s, 8)
	case s <= 255:
		w.code(0x190+s-144, 9)
	case s <= 279:
		w.code(s-256, 7)
	default:
		w.code(0xc0+s-280, 8)
	}
}

func fixed() bitWriter {
	var w bitWriter
	w.put(3, 3)
	return w
}

func dynamic(lengths ...int) bitWriter {
	var w bitWriter
	w.put(5, 3)
	w.put(0, 5)
	w.put(0, 5)
	w.put(len(lengths)-4, 4)
	for _, n := range lengths {
		w.put(n, 3)
	}
	return w
}

func invalidStreams() map[string][]byte {
	streams := map[string][]byte{"stored-complement": {1, 1, 0, 1, 0, 65}}
	for _, symbol := range []int{286, 287} {
		w := fixed()
		w.symbol(symbol)
		w.symbol(256)
		streams[fmt.Sprintf("literal-%d", symbol)] = w.data
	}
	w := fixed()
	w.symbol(257)
	w.code(0, 5)
	w.symbol(256)
	streams["distance-before-history"] = w.data
	for _, distance := range []int{30, 31} {
		w := fixed()
		w.symbol(65)
		w.symbol(257)
		w.code(distance, 5)
		w.symbol(256)
		streams[fmt.Sprintf("distance-%d", distance)] = w.data
	}
	streams["empty-code-tree"] = dynamic(0, 0, 0, 0).data
	streams["oversubscribed-code-tree"] = dynamic(1, 1, 1, 0).data
	streams["incomplete-code-tree"] = dynamic(0, 0, 0, 2).data
	w = dynamic(1, 0, 0, 1)
	w.code(1, 1)
	streams["repeat-16-first"] = w.data
	w = dynamic(0, 0, 1, 1)
	for i := 0; i < 2; i++ {
		w.code(1, 1)
		w.put(127, 7)
	}
	streams["repeat-overflow"] = w.data
	lengths := make([]int, 18)
	lengths[3], lengths[17] = 1, 1
	w = dynamic(lengths...)
	for i := 0; i < 258; i++ {
		code := 0
		if i == 65 || i == 66 {
			code = 1
		}
		w.code(code, 1)
	}
	streams["missing-end-code"] = w.data
	return streams
}

// The historical zlib diagnostics and their order come from the original manifest.
func adversarial(root string) {
	streams := invalidStreams()
	var files bytes.Buffer
	files.WriteByte('{')
	history := []struct{ name, message string }{
		{"stored-complement", "invalid stored block lengths"},
		{"literal-286", "invalid literal/length code"},
		{"literal-287", "invalid literal/length code"},
		{"distance-before-history", "invalid distance too far back"},
		{"distance-30", "invalid distance code"},
		{"distance-31", "invalid distance code"},
		{"empty-code-tree", "incomplete or truncated stream"},
		{"oversubscribed-code-tree", "invalid code lengths set"},
		{"incomplete-code-tree", "invalid code lengths set"},
		{"repeat-16-first", "invalid bit length repeat"},
		{"repeat-overflow", "invalid bit length repeat"},
		{"missing-end-code", "invalid code -- missing end-of-block"},
	}
	for i, item := range history {
		data := streams[item.name]
		reader := flate.NewReader(bytes.NewReader(data))
		_, rejection := io.Copy(io.Discard, reader)
		reader.Close()
		if rejection == nil {
			log.Fatalf("compress/flate accepted %s", item.name)
		}
		name := "raw-invalid-" + item.name + ".deflate"
		write(root, name, data)
		code := -3
		if item.name == "empty-code-tree" {
			code = -5
		}
		row := struct {
			Bytes  int    `json:"bytes"`
			SHA    string `json:"sha256"`
			Python string `json:"python_zlib_rejection"`
			Go     string `json:"go_flate_rejection"`
		}{len(data), fmt.Sprintf("%x", sha256.Sum256(data)), fmt.Sprintf("Error %d while decompressing data: %s", code, item.message), rejection.Error()}
		encoded, err := json.Marshal(row)
		check(err)
		if i > 0 {
			files.WriteByte(',')
		}
		fmt.Fprintf(&files, "%q:%s", name, encoded)
	}
	files.WriteByte('}')
	writeJSON(root, "raw-invalid-manifest.json", "  ", struct {
		Generator string          `json:"generator"`
		Version   string          `json:"zlib_version"`
		Files     json.RawMessage `json:"files"`
	}{"Independent Python bitwriter; RFC1951 canonical fixed codes and explicit dynamic headers", "1.2.12", files.Bytes()})
}

// CPython seeds MT19937 with init_by_array, even for a one-word integer.
type random struct {
	mt    [624]uint32
	index int
}

func newRandom(seed uint32) *random {
	r := &random{index: 624}
	r.mt[0] = 19650218
	for i := 1; i < len(r.mt); i++ {
		prev := r.mt[i-1]
		r.mt[i] = 1812433253*(prev^(prev>>30)) + uint32(i)
	}
	i := 1
	advance := func() {
		i++
		if i == len(r.mt) {
			r.mt[0] = r.mt[i-1]
			i = 1
		}
	}
	for range r.mt {
		prev := r.mt[i-1]
		r.mt[i] = (r.mt[i] ^ ((prev ^ (prev >> 30)) * 1664525)) + seed
		advance()
	}
	for k := 1; k < len(r.mt); k++ {
		prev := r.mt[i-1]
		r.mt[i] = (r.mt[i] ^ ((prev ^ (prev >> 30)) * 1566083941)) - uint32(i)
		advance()
	}
	r.mt[0] = 0x80000000
	return r
}

func (r *random) word() uint32 {
	if r.index == len(r.mt) {
		for i := range r.mt {
			y := r.mt[i]&0x80000000 | r.mt[(i+1)%624]&0x7fffffff
			r.mt[i] = r.mt[(i+397)%624] ^ (y >> 1)
			if y&1 != 0 {
				r.mt[i] ^= 0x9908b0df
			}
		}
		r.index = 0
	}
	y := r.mt[r.index]
	r.index++
	y ^= y >> 11
	y ^= (y << 7) & 0x9d2c5680
	y ^= (y << 15) & 0xefc60000
	return y ^ (y >> 18)
}

func (r *random) fraction() float64 {
	a, b := r.word()>>5, r.word()>>6
	return (float64(a)*67108864 + float64(b)) / 9007199254740992
}

func (r *random) below(n int) int {
	shift := 32 - bits.Len(uint(n))
	for {
		if x := int(r.word() >> shift); x < n {
			return x
		}
	}
}

func (r *random) choice(items []string) string { return items[r.below(len(items))] }

func (r *random) text(size int) []byte {
	words := strings.Fields("the of and to in is that for it as was with be by on not he this are or his from at which but have an had they you were their one all we can her has there been if more when will would who so no information about international development government language computer system between through during before Café Привет 日本語")
	separators := []string{" ", " ", " ", ", ", ". ", "\n"}
	var out bytes.Buffer
	for out.Len() < size {
		word := r.choice(words)
		if r.fraction() < 0.1 {
			chars := []rune(strings.ToLower(word))
			chars[0] = unicode.ToTitle(chars[0])
			word = string(chars)
		}
		if r.fraction() < 0.05 {
			word = strings.ToUpper(word)
		}
		out.WriteString(word)
		out.WriteString(r.choice(separators))
	}
	return out.Bytes()[:size]
}

func (r *random) binary(size int) []byte {
	out := make([]byte, 0, size+64)
	for len(out) < size {
		for range 1 + r.below(7) {
			out = append(out, byte(r.below(256)))
		}
		out = append(out, bytes.Repeat(out[len(out)-1:], r.below(12))...)
		if len(out) > 40 && r.fraction() < 0.3 {
			start := r.below(len(out) - 32)
			out = append(out, out[start:start+4+r.below(28)]...)
		}
	}
	return out[:size]
}

func brotli(root string) {
	check(os.MkdirAll(root, 0755))
	r := newRandom(7932)
	large := r.text(70000)
	large = append(large, r.binary(30000)...)
	large = append(large, bytes.Repeat([]byte("abcabcabd"), 4000)...)
	for range 20000 {
		large = append(large, byte(r.below(256)))
	}
	large = append(large, r.text(60000)...)
	large = append(large, make([]byte, 30000)...)
	inputs := map[string][]byte{"empty": {}, "one": {'Q'}, "text": r.text(6000), "binary": r.binary(3000), "repeat": bytes.Repeat([]byte("0123456789abcdef"), 4096), "large": large}
	version, err := exec.Command("brotli", "--version").Output()
	check(err)
	type stream struct {
		Bytes int    `json:"bytes"`
		Plain int    `json:"plain"`
		SHA   string `json:"sha256"`
	}
	streams := make(map[string]stream)
	for name, plain := range inputs {
		write(root, name+".bin", plain)
		for _, q := range []int{0, 1, 5, 9, 11} {
			for _, w := range []int{10, 16, 22} {
				cmd := exec.Command("brotli", "-c", "-q", strconv.Itoa(q), "--lgwin="+strconv.Itoa(w))
				cmd.Stdin = bytes.NewReader(plain)
				cmd.Stderr = os.Stderr
				wire, err := cmd.Output()
				check(err)
				filename := fmt.Sprintf("%s.q%d.w%d.br", name, q, w)
				write(root, filename, wire)
				streams[filename] = stream{len(wire), len(plain), fmt.Sprintf("%x", sha256.Sum256(wire))}
			}
		}
		// The largest window RFC 7932 defines (WBITS 24), at one quality:
		// what a decoder with the default history must take.
		cmd := exec.Command("brotli", "-c", "-q", "5", "--lgwin=24")
		cmd.Stdin = bytes.NewReader(plain)
		cmd.Stderr = os.Stderr
		wire, err := cmd.Output()
		check(err)
		filename := name + ".q5.w24.br"
		write(root, filename, wire)
		streams[filename] = stream{len(wire), len(plain), fmt.Sprintf("%x", sha256.Sum256(wire))}
	}
	writeJSON(root, "manifest.json", " ", struct {
		Generator string            `json:"generator"`
		Streams   map[string]stream `json:"streams"`
	}{strings.TrimSpace(string(version)), streams})
}

func main() {
	out := flag.String("out", "", "fixture output directory")
	flag.Parse()
	if *out == "" {
		log.Fatal("-out DIR is required")
	}
	check(os.MkdirAll(*out, 0755))
	adversarial(*out)
	brotli(filepath.Join(*out, "brotli"))
}
