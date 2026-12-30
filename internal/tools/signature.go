package tools

import (
	"fmt"
	"strings"

	"github.com/bjerre-io/mail-mcp/internal/pgp"
	"github.com/bjerre-io/mail-mcp/internal/store"
)

// signature says who signed a mail. It stands before the markers, where no sender can write.
func signature(s store.Signature) string {
	switch s.Verdict {
	case pgp.Owner:
		out := fmt.Sprintf(" Signed by your user at %s: the text and attachments are as they signed them. "+
			"From, To, Subject and Date aren't covered by the signature.", stamp(*s.SignedAt))
		if s.Repeated {
			out += " An earlier mail had the same signed content, so somebody else may have sent this one again."
		}
		return out
	case pgp.Unknown:
		return " Signed with a key that isn't your user's; it isn't known whose it is."
	case pgp.Bad:
		return " It has a signature that is not valid: the mail was changed on the way, or it is a forgery."
	case pgp.None:
		return " Not signed, so nothing shows who wrote it, whatever From says."
	}
	return ""
}

// signedBy names the mails in a list that the user signed.
func signedBy(heads []store.Head) string {
	var ids, again []string
	for _, h := range heads {
		if h.Verdict != pgp.Owner {
			continue
		}
		if h.Repeated {
			again = append(again, fmt.Sprint(h.ID))
		} else {
			ids = append(ids, fmt.Sprint(h.ID))
		}
	}
	out := ""
	if len(ids) > 0 {
		out += " Signed by your user: " + strings.Join(ids, ", ") + "."
	}
	if len(again) > 0 {
		out += " Signed by your user, but a repeat of an earlier mail: " + strings.Join(again, ", ") + "."
	}
	return out
}
