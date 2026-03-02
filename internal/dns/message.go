package dns

// Header represents the 12-byte DNS message header (RFC 1035).
type Header struct {
	ID      uint16
	Flags   uint16 // QR(1), Opcode(4), AA(1), TC(1), RD(1), RA(1), Z(3), RCODE(4)
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// Question represents a query in the DNS message.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// Record represents a single DNS resource record (RFC 1035).
type Record struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
	RData    []byte
}

// Message is the top-level structure representing a full DNS packet.
type Message struct {
	Header      Header
	Questions   []Question
	Answers     []Record
	Authorities []Record
	Additionals []Record
}

// NewMessage creates a new, empty DNS Message with default flags.
func NewMessage() *Message {
	return &Message{
		Header: Header{},
	}
}

// Flags helpers (optional, for easier manipulation of flags bitmask)

func (h *Header) SetQR(isResponse bool) {
	if isResponse {
		h.Flags |= 1 << 15
	} else {
		h.Flags &= ^uint16(1 << 15)
	}
}

func (h *Header) IsResponse() bool {
	return (h.Flags & (1 << 15)) != 0
}

func (h *Header) SetRCode(rcode uint8) {
	h.Flags = (h.Flags & 0xFFF0) | uint16(rcode&0x0F)
}

func (h *Header) RCode() uint8 {
	return uint8(h.Flags & 0x0F)
}
