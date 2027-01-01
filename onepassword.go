package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/1password/onepassword-sdk-go"
)

// openOnePassword opens the workspace's document in 1Password. It signs in
// with a service account if OP_SERVICE_ACCOUNT_TOKEN holds a token, a
// credential that stays out of the configuration. Otherwise it signs in
// through the desktop app, which asks for Touch ID, to the account the
// address names, or else OP_ACCOUNT, as the op CLI reads it.
func openOnePassword(ctx context.Context, cfg *Config) (Store, error) {
	// choose authentication
	var auth onepassword.ClientOption
	if token := os.Getenv("OP_SERVICE_ACCOUNT_TOKEN"); token != "" {
		auth = onepassword.WithServiceAccountToken(token)
	} else if cfg.Account != "" {
		auth = onepassword.WithDesktopAppIntegration(cfg.Account)
	} else if account := os.Getenv("OP_ACCOUNT"); account != "" {
		auth = onepassword.WithDesktopAppIntegration(account)
	} else {
		return nil, errors.New("name the 1Password account in the address (?account=<account>, as named at the top of the app's sidebar) or set OP_SERVICE_ACCOUNT_TOKEN")
	}

	// create client
	client, err := onepassword.NewClient(ctx, auth, onepassword.WithIntegrationInfo("optf", version))
	if err != nil {
		return nil, fmt.Errorf("1Password: %w", err)
	}

	return &onePasswordStore{
		client: client,
		vault:  cfg.Vault,
		item:   cfg.Item,
	}, nil
}

// onePasswordStore keeps a document in a 1Password Document item. The item's
// file is named as the item, as replacing a file may rename the item after it.
type onePasswordStore struct {
	client  *onepassword.Client
	vault   string
	item    string
	vaultID string
	itemID  string
	current *onepassword.Item
}

// Revision implements the Store interface. It gets the item alone, a few
// kilobytes, and leaves its file.
func (s *onePasswordStore) Revision(ctx context.Context) (string, error) {
	// find item
	item, ok, err := s.find(ctx)
	if err != nil || !ok {
		return "", err
	}

	// check item
	if item.Category != onepassword.ItemCategoryDocument || item.Document == nil {
		return "", fmt.Errorf("1Password: the item %s/%s is not a document", s.vault, s.item)
	}

	// keep item for the next save
	s.current = &item

	return itemRevision(item), nil
}

// Load implements the Store interface.
func (s *onePasswordStore) Load(ctx context.Context) ([]byte, string, error) {
	// get item
	revision, err := s.Revision(ctx)
	if err != nil || revision == "" {
		return nil, "", err
	}

	// read file
	data, err := s.client.Items().Files().Read(ctx, s.current.VaultID, s.current.ID, *s.current.Document)
	if err != nil {
		return nil, "", callError(err)
	}

	return data, revision, nil
}

// Save implements the Store interface.
func (s *onePasswordStore) Save(ctx context.Context, data []byte) (string, error) {
	// prepare file
	file := onepassword.DocumentCreateParams{
		Name:    s.item,
		Content: data,
	}

	// create item if missing
	if s.current == nil {
		if s.vaultID == "" {
			return "", errors.New("1Password: the vault is not resolved")
		}
		item, err := s.client.Items().Create(ctx, onepassword.ItemCreateParams{
			Category: onepassword.ItemCategoryDocument,
			VaultID:  s.vaultID,
			Title:    s.item,
			Document: &file,
		})
		if err != nil {
			return "", callError(err)
		}
		s.itemID = item.ID
		s.current = &item
		return itemRevision(item), nil
	}

	// replace file
	item, err := s.client.Items().Files().ReplaceDocument(ctx, *s.current, file)
	if err != nil {
		return "", callError(err)
	}
	s.current = &item

	return itemRevision(item), nil
}

func (s *onePasswordStore) find(ctx context.Context) (onepassword.Item, bool, error) {
	// resolve vault
	if s.vaultID == "" {
		vaults, err := s.client.Vaults().List(ctx)
		if err != nil {
			return onepassword.Item{}, false, callError(err)
		}
		var ids []string
		for _, vault := range vaults {
			if vault.Title == s.vault || vault.ID == s.vault {
				ids = append(ids, vault.ID)
			}
		}
		if len(ids) == 0 {
			return onepassword.Item{}, false, fmt.Errorf("1Password: no vault %q", s.vault)
		} else if len(ids) > 1 {
			return onepassword.Item{}, false, fmt.Errorf("1Password: more than one vault %q", s.vault)
		}
		s.vaultID = ids[0]
	}

	// resolve item
	if s.itemID == "" {
		items, err := s.client.Items().List(ctx, s.vaultID)
		if err != nil {
			return onepassword.Item{}, false, callError(err)
		}
		var ids []string
		for _, item := range items {
			if item.State == onepassword.ItemStateActive && (item.Title == s.item || item.ID == s.item) {
				ids = append(ids, item.ID)
			}
		}
		if len(ids) == 0 {
			s.current = nil
			return onepassword.Item{}, false, nil
		} else if len(ids) > 1 {
			return onepassword.Item{}, false, fmt.Errorf("1Password: more than one item %q in %q", s.item, s.vault)
		}
		s.itemID = ids[0]
	}

	// get item
	item, err := s.client.Items().Get(ctx, s.vaultID, s.itemID)
	if err != nil {
		return onepassword.Item{}, false, callError(err)
	}

	return item, true, nil
}

// itemRevision returns an item's version and the ID of its file, so that two
// writes that started from the same version still differ.
func itemRevision(item onepassword.Item) string {
	var file string
	if item.Document != nil {
		file = item.Document.ID
	}
	return fmt.Sprintf("%d/%s", item.Version, file)
}

// callError returns the error of a failed call to 1Password. The SDK does not
// tell a lost connection from other failures, so all but those it names count
// as transient.
func callError(err error) error {
	// wrap error
	wrapped := fmt.Errorf("1Password: %w", err)

	// check for errors that stay
	var limit *onepassword.RateLimitExceededError
	var auth *onepassword.AuthExpiredError
	if errors.As(err, &limit) || errors.As(err, &auth) {
		return wrapped
	}

	return &TransientError{Err: wrapped}
}
