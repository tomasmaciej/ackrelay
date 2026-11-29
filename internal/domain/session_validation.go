package domain

func (i SessionInfo) Validate(l Limits) error {
	if !validString(i.ID, l.MaxIDBytes) || !validString(i.UserID, l.MaxIDBytes) || (i.DeviceID != "" && !validString(i.DeviceID, l.MaxIDBytes)) {
		return ErrInvalidRecipients
	}
	if i.ClientKind != "" && !validString(string(i.ClientKind), l.MaxIDBytes) {
		return ErrInvalidClientKind
	}
	if !i.Transport.Valid() {
		return ErrInvalidTransport
	}
	return nil
}
