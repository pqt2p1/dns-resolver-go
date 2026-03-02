package dns

import (
	"encoding/binary"
	"errors"
	"strings"
)

var (
	ErrInvalidHeader = errors.New("invalid DNS header")
	ErrBufferTooShort = errors.New("buffer too short")
	ErrInvalidPointer = errors.New("invalid DNS pointer")
)

// Parser helps parse a raw DNS payload.
type Parser struct {
	data   []byte
	offset int
}

// NewParser creates a new Parser with the given raw DNS payload.
func NewParser(data []byte) *Parser {
	return &Parser{data: data, offset: 0}
}

// Parse parses the whole DNS message.
func (p *Parser) Parse() (*Message, error) {
	msg := NewMessage()

	// 1. Parse Header
	header, err := p.ParseHeader()
	if err != nil {
		return nil, err
	}
	msg.Header = *header

	// 2. Parse Questions
	for i := 0; i < int(msg.Header.QDCount); i++ {
		q, err := p.ParseQuestion()
		if err != nil {
			return nil, err
		}
		msg.Questions = append(msg.Questions, *q)
	}

	// 3. Parse Answers
	for i := 0; i < int(msg.Header.ANCount); i++ {
		r, err := p.ParseRecord()
		if err != nil {
			return nil, err
		}
		msg.Answers = append(msg.Answers, *r)
	}

	// 4. Parse Authorities
	for i := 0; i < int(msg.Header.NSCount); i++ {
		r, err := p.ParseRecord()
		if err != nil {
			return nil, err
		}
		msg.Authorities = append(msg.Authorities, *r)
	}

	// 5. Parse Additionals
	for i := 0; i < int(msg.Header.ARCount); i++ {
		r, err := p.ParseRecord()
		if err != nil {
			return nil, err
		}
		msg.Additionals = append(msg.Additionals, *r)
	}

	return msg, nil
}

// ParseHeader reads the 12-byte header.
func (p *Parser) ParseHeader() (*Header, error) {
	if p.offset+12 > len(p.data) {
		return nil, ErrInvalidHeader
	}
	header := &Header{
		ID:      binary.BigEndian.Uint16(p.data[p.offset : p.offset+2]),
		Flags:   binary.BigEndian.Uint16(p.data[p.offset+2 : p.offset+4]),
		QDCount: binary.BigEndian.Uint16(p.data[p.offset+4 : p.offset+6]),
		ANCount: binary.BigEndian.Uint16(p.data[p.offset+6 : p.offset+8]),
		NSCount: binary.BigEndian.Uint16(p.data[p.offset+8 : p.offset+10]),
		ARCount: binary.BigEndian.Uint16(p.data[p.offset+10 : p.offset+12]),
	}
	p.offset += 12
	return header, nil
}

// ParseQuestion parses a Question section.
func (p *Parser) ParseQuestion() (*Question, error) {
	name, err := p.ParseName()
	if err != nil {
		return nil, err
	}

	if p.offset+4 > len(p.data) {
		return nil, ErrBufferTooShort
	}

	q := &Question{
		Name:  name,
		Type:  binary.BigEndian.Uint16(p.data[p.offset : p.offset+2]),
		Class: binary.BigEndian.Uint16(p.data[p.offset+2 : p.offset+4]),
	}
	p.offset += 4
	return q, nil
}

// ParseRecord parses a Resource Record.
func (p *Parser) ParseRecord() (*Record, error) {
	name, err := p.ParseName()
	if err != nil {
		return nil, err
	}

	if p.offset+10 > len(p.data) {
		return nil, ErrBufferTooShort
	}

	r := &Record{
		Name:     name,
		Type:     binary.BigEndian.Uint16(p.data[p.offset : p.offset+2]),
		Class:    binary.BigEndian.Uint16(p.data[p.offset+2 : p.offset+4]),
		TTL:      binary.BigEndian.Uint32(p.data[p.offset+4 : p.offset+8]),
		RDLength: binary.BigEndian.Uint16(p.data[p.offset+8 : p.offset+10]),
	}
	p.offset += 10

	if p.offset+int(r.RDLength) > len(p.data) {
		return nil, ErrBufferTooShort
	}

	r.RData = p.data[p.offset : p.offset+int(r.RDLength)]
	p.offset += int(r.RDLength)

	return r, nil
}

// ParseName parses a standard or compressed DNS domain name.
func (p *Parser) ParseName() (string, error) {
	var parts []string
	originalOffset := p.offset
	jumped := false
	maxJumps := 10 // Prevent infinite loops
	jumpsPerformed := 0

	for {
		if jumpsPerformed > maxJumps {
			return "", ErrInvalidPointer
		}

		if p.offset >= len(p.data) {
			return "", ErrBufferTooShort
		}

		length := int(p.data[p.offset])

		// Check if it's a pointer (two MSBs are 11)
		if (length & 0xC0) == 0xC0 {
			if !jumped {
				originalOffset = p.offset + 2
				jumped = true
			}

			if p.offset+2 > len(p.data) {
				return "", ErrBufferTooShort
			}
			newOffset := binary.BigEndian.Uint16(p.data[p.offset:p.offset+2]) & 0x3FFF
			p.offset = int(newOffset)
			jumpsPerformed++
			continue
		}

		p.offset++

		// Length 0 means root component (end of name)
		if length == 0 {
			break
		}

		if p.offset+length > len(p.data) {
			return "", ErrBufferTooShort
		}

		parts = append(parts, string(p.data[p.offset:p.offset+length]))
		p.offset += length
	}

	if jumped {
		p.offset = originalOffset
	}

	return strings.Join(parts, "."), nil
}
