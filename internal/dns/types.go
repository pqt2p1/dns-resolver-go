package dns

// Type constants for DNS Resource Records (RFC 1035, etc.)
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28 // RFC 3596
	TypeSRV   uint16 = 33 // RFC 2782
	TypeANY   uint16 = 255
)

// Class constants
const (
	ClassIN uint16 = 1   // Internet
	ClassCS uint16 = 2   // CSNET (Obsolete)
	ClassCH uint16 = 3   // CHAOS
	ClassHS uint16 = 4   // Hesiod
	ClassANY uint16 = 255
)

// Response Code (RCODE) constants
const (
	RcodeSuccess        uint8 = 0
	RcodeFormatError    uint8 = 1
	RcodeServerFailure  uint8 = 2
	RcodeNameError      uint8 = 3 // NXDOMAIN
	RcodeNotImplemented uint8 = 4
	RcodeRefused        uint8 = 5
)
