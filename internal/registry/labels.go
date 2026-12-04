package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/TabbyML/protobay/internal/audit"
	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/webhooks"
)

// ModuleLabelRefInput identifies a label by ID or by owner/module/label name
// (buf.registry.module LabelRef). Exactly one form must be set.
type ModuleLabelRefInput struct {
	ID     string
	Owner  string
	Module string
	Label  string
}

// String renders the reference for error messages.
func (r ModuleLabelRefInput) String() string {
	if r.ID != "" {
		return r.ID
	}
	return r.Owner + "/" + r.Module + ":" + r.Label
}

// LabelArchiveFilter selects labels by archive state in ListLabels.
type LabelArchiveFilter int

const (
	LabelArchiveFilterUnarchivedOnly LabelArchiveFilter = iota
	LabelArchiveFilterArchivedOnly
	LabelArchiveFilterAll
)

// ListLabelsInput filters and pages ListLabels.
type ListLabelsInput struct {
	Resource      ResourceRefInput
	Page          storage.Page
	OrderBy       storage.LabelOrderBy // zero value: create_time
	Desc          bool                 // descending when true, ascending when false
	NameQuery     string               // optional case-insensitive substring filter
	ArchiveFilter LabelArchiveFilter
}

// ListLabelHistoryInput filters and pages ListLabelHistory.
type ListLabelHistoryInput struct {
	Label                         ModuleLabelRefInput
	Page                          storage.Page
	Desc                          bool
	StartCommitID                 string // optional: start listing at this commit (must be in the history)
	OnlyCommitsWithChangedDigests bool
}

// LabelHistoryValue is one label history entry with its commit.
type LabelHistoryValue struct {
	Entry  storage.LabelHistoryEntry
	Commit storage.Commit
}

// CreateOrUpdateLabelInput points a label at a commit of the label's module.
type CreateOrUpdateLabelInput struct {
	Label    ModuleLabelRefInput
	CommitID string
}

// resolveLabelRef resolves a label and its module (no authorization). With a
// name ref, labelMayNotExist returns the module and a zero Label when the label
// does not exist yet (for CreateOrUpdateLabels).
func resolveLabelRef(ctx context.Context, meta storage.MetadataStore, ref ModuleLabelRefInput, labelMayNotExist bool) (storage.Module, storage.Label, error) {
	switch {
	case ref.ID != "" && (ref.Owner != "" || ref.Module != "" || ref.Label != ""):
		return storage.Module{}, storage.Label{}, invalidArgumentf("label ref must set either id or name, not both")
	case ref.ID != "":
		l, err := meta.GetLabelByID(ctx, ref.ID)
		if err != nil {
			return storage.Module{}, storage.Label{}, fmt.Errorf("label %q: %w", ref.ID, err)
		}
		m, err := meta.GetModuleByID(ctx, l.ModuleID)
		if err != nil {
			return storage.Module{}, storage.Label{}, fmt.Errorf("label %q module: %w", ref.ID, err)
		}
		return m, l, nil
	case ref.Owner != "" && ref.Module != "" && ref.Label != "":
		m, err := resolveModuleRef(ctx, meta, ModuleRefInput{Owner: ref.Owner, Module: ref.Module})
		if err != nil {
			return storage.Module{}, storage.Label{}, err
		}
		l, err := meta.GetLabelByName(ctx, m.ID, ref.Label)
		if err != nil {
			if labelMayNotExist && errors.Is(err, storage.ErrNotFound) {
				return m, storage.Label{}, nil
			}
			return m, storage.Label{}, fmt.Errorf("label %s: %w", ref, err)
		}
		return m, l, nil
	default:
		return storage.Module{}, storage.Label{}, invalidArgumentf("label ref requires an id or an owner, module and label name")
	}
}

// resolveReadableLabel resolves ref and checks read access to its module.
// Read access is checked before a missing label is reported.
func (s *Service) resolveReadableLabel(ctx context.Context, ref ModuleLabelRefInput) (storage.Label, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return storage.Label{}, err
	}
	m, l, err := resolveLabelRef(ctx, s.meta, ref, true)
	if err != nil {
		return storage.Label{}, err
	}
	if err := s.checkModuleReadNotFound(ctx, m); err != nil {
		if ref.ID != "" {
			return storage.Label{}, fmt.Errorf("label %q: %w", ref.ID, err)
		}
		return storage.Label{}, moduleRefError(ModuleRefInput{Owner: ref.Owner, Module: ref.Module}, err)
	}
	if l.ID == "" {
		return storage.Label{}, fmt.Errorf("label %s: %w", ref, storage.ErrNotFound)
	}
	return l, nil
}

// GetLabels returns the labels identified by refs in request order (archived labels included).
func (s *Service) GetLabels(ctx context.Context, refs []ModuleLabelRefInput) ([]storage.Label, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, invalidArgumentf("at least one label ref is required")
	}
	out := make([]storage.Label, 0, len(refs))
	for _, ref := range refs {
		l, err := s.resolveReadableLabel(ctx, ref)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// ListLabels lists labels for a resource: all labels of a module, the label
// itself for a label ref, or the labels pointing at a commit for a commit ref.
// NameQuery and ArchiveFilterArchivedOnly are applied after paging, so pages may
// hold fewer than Page.Size labels.
func (s *Service) ListLabels(ctx context.Context, in ListLabelsInput) ([]storage.Label, string, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, "", err
	}
	if err := validatePageToken(in.Page.Token); err != nil {
		return nil, "", err
	}
	if in.OrderBy != storage.LabelOrderByCreateTime && in.OrderBy != storage.LabelOrderByUpdateTime {
		return nil, "", invalidArgumentf("unsupported label order_by %d", in.OrderBy)
	}
	res, err := s.ResolveResource(ctx, in.Resource)
	if err != nil {
		return nil, "", err
	}
	nameQuery := strings.ToLower(in.NameQuery)
	keep := func(l storage.Label) bool {
		archived := l.ArchiveTime != nil
		switch in.ArchiveFilter {
		case LabelArchiveFilterUnarchivedOnly:
			if archived {
				return false
			}
		case LabelArchiveFilterArchivedOnly:
			if !archived {
				return false
			}
		}
		return strings.Contains(strings.ToLower(l.Name), nameQuery)
	}
	if res.Kind == ResourceKindLabel {
		if in.Page.Token != "" || !keep(res.Label) {
			return nil, "", nil
		}
		return []storage.Label{res.Label}, "", nil
	}
	q := storage.ListLabelsQuery{
		ModuleID:        res.Module.ID,
		IncludeArchived: in.ArchiveFilter != LabelArchiveFilterUnarchivedOnly,
		Page:            in.Page,
		OrderBy:         in.OrderBy,
		Desc:            in.Desc,
	}
	if res.Kind == ResourceKindCommit {
		q.CommitID = res.Commit.ID
	}
	labels, next, err := s.meta.ListLabels(ctx, q)
	if err != nil {
		return nil, "", err
	}
	out := make([]storage.Label, 0, len(labels))
	for _, l := range labels {
		if keep(l) {
			out = append(out, l)
		}
	}
	return out, next, nil
}

// ListLabelHistory lists the commits a label pointed to over time (archived
// labels included). The full history is filtered in memory, then paged.
func (s *Service) ListLabelHistory(ctx context.Context, in ListLabelHistoryInput) ([]LabelHistoryValue, string, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, "", err
	}
	offset, limit, err := memoryPageBounds(in.Page)
	if err != nil {
		return nil, "", err
	}
	l, err := s.resolveReadableLabel(ctx, in.Label)
	if err != nil {
		return nil, "", err
	}
	var entries []storage.LabelHistoryEntry
	page := storage.Page{Size: 250}
	for {
		batch, next, err := s.meta.ListLabelHistory(ctx, l.ID, page, false)
		if err != nil {
			return nil, "", err
		}
		entries = append(entries, batch...)
		if next == "" {
			break
		}
		page.Token = next
	}

	commits := make(map[string]storage.Commit)
	values := make([]LabelHistoryValue, 0, len(entries))
	var prevB5 []byte
	for _, e := range entries {
		c, ok := commits[e.CommitID]
		if !ok {
			if c, err = s.meta.GetCommit(ctx, e.CommitID); err != nil {
				return nil, "", fmt.Errorf("label history commit %s: %w", e.CommitID, err)
			}
			commits[e.CommitID] = c
		}
		changed := !slices.Equal(c.B5Digest, prevB5)
		prevB5 = c.B5Digest
		if in.OnlyCommitsWithChangedDigests && !changed {
			continue
		}
		values = append(values, LabelHistoryValue{Entry: e, Commit: c})
	}
	if in.Desc {
		slices.Reverse(values)
	}
	if in.StartCommitID != "" {
		start, err := NormalizeCommitID(in.StartCommitID)
		if err != nil {
			return nil, "", err
		}
		i := slices.IndexFunc(values, func(v LabelHistoryValue) bool { return v.Commit.ID == start })
		if i < 0 {
			return nil, "", fmt.Errorf("start commit %s is not in the history of label %s: %w", start, in.Label, storage.ErrNotFound)
		}
		values = values[i:]
	}
	if offset >= len(values) {
		return nil, "", nil
	}
	end := min(offset+limit, len(values))
	next := ""
	if end < len(values) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return values[offset:end], next, nil
}

// memoryPageBounds decodes a storage-format page token for in-memory paging
// (Size 0 => 50; max 250).
func memoryPageBounds(p storage.Page) (offset, limit int, err error) {
	if err := validatePageToken(p.Token); err != nil {
		return 0, 0, err
	}
	if p.Token != "" {
		raw, _ := base64.RawURLEncoding.DecodeString(p.Token)
		offset, _ = strconv.Atoi(string(raw))
	}
	limit = p.Size
	if limit <= 0 {
		limit = 50
	}
	return offset, min(limit, 250), nil
}

// CreateOrUpdateLabels creates or moves each label to its commit atomically,
// requiring write access to the label's module. The commit must belong to that
// module.
func (s *Service) CreateOrUpdateLabels(ctx context.Context, inputs []CreateOrUpdateLabelInput) ([]storage.Label, error) {
	p := auth.FromContext(ctx)
	if !p.Authenticated() {
		return nil, ErrUnauthenticated
	}
	if p.TokenScope == storage.TokenScopeRead {
		return nil, ErrPermissionDenied
	}
	if err := s.checkWriteRate(p); err != nil {
		return nil, err
	}
	if len(inputs) == 0 {
		return nil, invalidArgumentf("at least one label is required")
	}
	userID := p.UserID
	now := s.timestamp()
	out := make([]storage.Label, 0, len(inputs))
	var events []webhooks.Event
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		out = out[:0]
		events = events[:0]
		for _, in := range inputs {
			m, l, err := resolveLabelRef(ctx, tx, in.Label, true)
			if err != nil {
				return err
			}
			if err := checkModuleWrite(ctx, tx, m); err != nil {
				return fmt.Errorf("label %s: %w", in.Label, err)
			}
			name := in.Label.Label
			if l.ID != "" {
				name = l.Name
			}
			commitID, err := NormalizeCommitID(in.CommitID)
			if err != nil {
				return err
			}
			c, err := tx.GetCommit(ctx, commitID)
			if err != nil {
				return fmt.Errorf("commit %s: %w", commitID, err)
			}
			if c.ModuleID != m.ID {
				return invalidArgumentf("commit %s does not belong to the module of label %s", commitID, in.Label)
			}
			updated, err := tx.UpsertLabel(ctx, m.ID, name, commitID, userID, now)
			if err != nil {
				return fmt.Errorf("label %s: %w", in.Label, err)
			}
			out = append(out, updated)
			if s.opts.Webhooks != nil {
				ownerName := ownerNameOrID(ctx, tx, in.Label.Owner, m.OwnerID)
				events = append(events, webhooks.Event{
					Event:     webhooks.EventLabelUpdated,
					Timestamp: now,
					Registry:  s.opts.PublicHost,
					OwnerID:   m.OwnerID,
					ModuleID:  m.ID,
					Owner:     ownerName,
					Module:    m.Name,
					CommitID:  c.ID,
					B5Digest:  digest.String(digest.TypeB5, c.B5Digest),
					Label:     updated.Name,
					Actor:     auditActor(p),
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if s.opts.Webhooks != nil {
		for _, ev := range events {
			s.opts.Webhooks.Emit(ev)
		}
	}
	return out, nil
}

// ArchiveLabels archives each label atomically (write access required).
func (s *Service) ArchiveLabels(ctx context.Context, refs []ModuleLabelRefInput) error {
	return s.setLabelsArchived(ctx, refs, true)
}

// UnarchiveLabels unarchives each label atomically (write access required).
func (s *Service) UnarchiveLabels(ctx context.Context, refs []ModuleLabelRefInput) error {
	return s.setLabelsArchived(ctx, refs, false)
}

func (s *Service) setLabelsArchived(ctx context.Context, refs []ModuleLabelRefInput, archived bool) error {
	p := auth.FromContext(ctx)
	action := "label.unarchive"
	if archived {
		action = "label.archive"
	}
	logFail := func(err error) error {
		targets := make([]string, 0, len(refs))
		for _, ref := range refs {
			targets = append(targets, ref.String())
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  action,
			Target:  "label:" + strings.Join(targets, ","),
			Outcome: auditErrorOutcome(err),
			Attrs:   []slog.Attr{slog.String("error", err.Error())},
		})
		return err
	}
	if !p.Authenticated() {
		return logFail(ErrUnauthenticated)
	}
	if p.TokenScope == storage.TokenScopeRead {
		return logFail(ErrPermissionDenied)
	}
	if err := s.checkWriteRate(p); err != nil {
		return logFail(err)
	}
	if len(refs) == 0 {
		return logFail(invalidArgumentf("at least one label ref is required"))
	}
	type labelAudit struct {
		target   string
		labelID  string
		moduleID string
	}
	now := s.timestamp()
	audits := make([]labelAudit, 0, len(refs))
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		audits = audits[:0]
		for _, ref := range refs {
			m, l, err := resolveLabelRef(ctx, tx, ref, true)
			if err != nil {
				return err
			}
			if err := checkModuleWrite(ctx, tx, m); err != nil {
				return fmt.Errorf("label %s: %w", ref, err)
			}
			if l.ID == "" {
				return fmt.Errorf("label %s: %w", ref, storage.ErrNotFound)
			}
			if _, err := tx.SetLabelArchived(ctx, l.ID, archived, now); err != nil {
				return fmt.Errorf("label %s: %w", ref, err)
			}
			ownerName := ownerNameOrID(ctx, tx, ref.Owner, m.OwnerID)
			audits = append(audits, labelAudit{
				target:   "label:" + ownerName + "/" + m.Name + ":" + l.Name,
				labelID:  l.ID,
				moduleID: m.ID,
			})
		}
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for _, a := range audits {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  action,
			Target:  a.target,
			Outcome: audit.OutcomeSuccess,
			Attrs: []slog.Attr{
				slog.String("label_id", a.labelID),
				slog.String("module_id", a.moduleID),
			},
		})
	}
	return nil
}
