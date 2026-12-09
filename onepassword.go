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

// Load implements the Store interface.
func (s *onePasswordStore) Load(ctx context.Context) ([]byte, bool, error) {
	// find item
	item, ok, err := s.find(ctx)
	if err != nil || !ok {
		return nil, false, err
	}

	// check item
	if item.Category != onepassword.ItemCategoryDocument || item.Document == nil {
		return nil, false, fmt.Errorf("1Password: the item %s/%s is not a document", s.vault, s.item)
	}

	// read file
	data, err := s.client.Items().Files().Read(ctx, item.VaultID, item.ID, *item.Document)
	if err != nil {
		return nil, false, fmt.Errorf("1Password: %w", err)
	}

	// keep item for the next save
	s.current = &item

	return data, true, nil
}

// Save implements the Store interface.
func (s *onePasswordStore) Save(ctx context.Context, data []byte) error {
	// prepare file
	file := onepassword.DocumentCreateParams{
		Name:    s.item,
		Content: data,
	}

	// create item if missing
	if s.current == nil {
		if s.vaultID == "" {
			return errors.New("1Password: the vault is not resolved")
		}
		item, err := s.client.Items().Create(ctx, onepassword.ItemCreateParams{
			Category: onepassword.ItemCategoryDocument,
			VaultID:  s.vaultID,
			Title:    s.item,
			Document: &file,
		})
		if err != nil {
			return fmt.Errorf("1Password: %w", err)
		}
		s.itemID = item.ID
		s.current = &item
		return nil
	}

	// replace file
	item, err := s.client.Items().Files().ReplaceDocument(ctx, *s.current, file)
	if err != nil {
		return fmt.Errorf("1Password: %w", err)
	}
	s.current = &item

	return nil
}

func (s *onePasswordStore) find(ctx context.Context) (onepassword.Item, bool, error) {
	// resolve vault
	if s.vaultID == "" {
		vaults, err := s.client.Vaults().List(ctx)
		if err != nil {
			return onepassword.Item{}, false, fmt.Errorf("1Password: %w", err)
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
			return onepassword.Item{}, false, fmt.Errorf("1Password: %w", err)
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
		return onepassword.Item{}, false, fmt.Errorf("1Password: %w", err)
	}

	return item, true, nil
}
