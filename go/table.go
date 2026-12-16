package purple

import "encoding/hex"

var (
	tableAPI        = reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f")
	tableLicenses   = reveal("74b8c8abec5036a287bf9e06df")
	tableTrials     = reveal("74b8c8abf44b3ca685bfd40684387ea0")
	tableUpdates    = reveal("74b8c8abf54931a69da988")
	tableDevice     = reveal("2bbb8bf4ec5c78a38cba921695747ae591")
	tableCheckpoint = reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa")
)

func reveal(text string) string {
	k := []byte{0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15}
	b, _ := hex.DecodeString(text)
	for i := range b {
		b[i] ^= k[i%len(k)] ^ byte((i*47)&0xff)
	}
	return string(b)
}
