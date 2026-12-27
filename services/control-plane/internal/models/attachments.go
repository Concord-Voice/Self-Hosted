package models

// AttachmentSummary is the metadata for a file attached to a message, used in API responses.
type AttachmentSummary struct {
	ID       string `json:"id"`
	FileType string `json:"file_type"`
	MimeType string `json:"mime_type"`
	FileSize int64  `json:"file_size"`
	// UploaderID remains the E2EE-bound input. UploaderDeleted tells clients not
	// to resolve a profile and to render neutral attribution instead.
	UploaderID      string  `json:"uploader_id,omitempty"`
	UploaderDeleted bool    `json:"uploader_deleted,omitempty"`
	KeyVersion      *int    `json:"key_version,omitempty"`
	ChannelID       *string `json:"channel_id,omitempty"`
	ConversationID  *string `json:"conversation_id,omitempty"`
	E2EEFormat      *string `json:"e2ee_format,omitempty"`
}
