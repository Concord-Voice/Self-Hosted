CREATE TABLE server_member_restrictions (
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    timed_out_until TIMESTAMPTZ NULL,
    server_muted BOOLEAN NOT NULL DEFAULT false,
    server_deafened BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, user_id),
    CONSTRAINT server_member_restrictions_deafen_implies_mute CHECK (NOT server_deafened OR server_muted)
);

CREATE INDEX idx_server_member_restrictions_user_id ON server_member_restrictions (user_id);
