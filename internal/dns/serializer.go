package dns

import (
	"encoding/binary"
	"strings"
)

// Serializer helps build a byte slice from a DNS Message.
type Serializer struct {
	data   []byte
	offset int
}

// NewSerializer creates a new Serializer with an initial capacity.
func NewSerializer() *Serializer {
	return &Serializer{data: make([]byte, 512), offset: 0}
}

// Serialize converts a Message into a byte slice.
func (s *Serializer) Serialize(msg *Message) []byte {
	// First update the header counts
	msg.Header.QDCount = uint16(len(msg.Questions))
	msg.Header.ANCount = uint16(len(msg.Answers))
	msg.Header.NSCount = uint16(len(msg.Authorities))
	msg.Header.ARCount = uint16(len(msg.Additionals))

	s.SerializeHeader(&msg.Header)

	for i := range msg.Questions {
		s.SerializeQuestion(&msg.Questions[i])
	}
	for i := range msg.Answers {
		s.SerializeRecord(&msg.Answers[i])
	}
	for i := range msg.Authorities {
		s.SerializeRecord(&msg.Authorities[i])
	}
	for i := range msg.Additionals {
		s.SerializeRecord(&msg.Additionals[i])
	}

	return s.data[:s.offset]
}

func (s *Serializer) ensureCapacity(n int) {
	if s.offset+n > len(s.data) {
		newData := make([]byte, len(s.data)*2+n)
		copy(newData, s.data)
		s.data = newData
	}
}

// SerializeHeader writes the 12-byte header.
func (s *Serializer) SerializeHeader(header *Header) {
	s.ensureCapacity(12)
	binary.BigEndian.PutUint16(s.data[s.offset:], header.ID)
	binary.BigEndian.PutUint16(s.data[s.offset+2:], header.Flags)
	binary.BigEndian.PutUint16(s.data[s.offset+4:], header.QDCount)
	binary.BigEndian.PutUint16(s.data[s.offset+6:], header.ANCount)
	binary.BigEndian.PutUint16(s.data[s.offset+8:], header.NSCount)
	binary.BigEndian.PutUint16(s.data[s.offset+10:], header.ARCount)
	s.offset += 12
}

// SerializeQuestion writes a Question section.
func (s *Serializer) SerializeQuestion(q *Question) {
	s.SerializeName(q.Name)
	s.ensureCapacity(4)
	binary.BigEndian.PutUint16(s.data[s.offset:], q.Type)
	binary.BigEndian.PutUint16(s.data[s.offset+2:], q.Class)
	s.offset += 4
}

// SerializeRecord writes a Resource Record.
func (s *Serializer) SerializeRecord(r *Record) {
	s.SerializeName(r.Name)
	s.ensureCapacity(10)
	binary.BigEndian.PutUint16(s.data[s.offset:], r.Type)
	binary.BigEndian.PutUint16(s.data[s.offset+2:], r.Class)
	binary.BigEndian.PutUint32(s.data[s.offset+4:], r.TTL)
	binary.BigEndian.PutUint16(s.data[s.offset+8:], r.RDLength)
	s.offset += 10

	if r.RDLength > 0 {
		s.ensureCapacity(int(r.RDLength))
		copy(s.data[s.offset:], r.RData)
		s.offset += int(r.RDLength)
	}
}

// SerializeName writes a domain name (without compression for simplicity).
func (s *Serializer) SerializeName(name string) {
	if name == "." || name == "" {
		s.ensureCapacity(1)
		s.data[s.offset] = 0
		s.offset++
		return
	}

	parts := strings.Split(name, ".")
	for _, part := range parts {
		if len(part) == 0 {
			continue // Handle trailing dot
		}
		s.ensureCapacity(1 + len(part))
		s.data[s.offset] = byte(len(part))
		s.offset++
		copy(s.data[s.offset:], []byte(part))
		s.offset += len(part)
	}

	// Null byte to terminate root
	s.ensureCapacity(1)
	s.data[s.offset] = 0
	s.offset++
}
