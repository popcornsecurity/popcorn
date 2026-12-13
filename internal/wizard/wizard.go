package wizard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/popcornsecurity/popcorn/internal/app"
	"github.com/popcornsecurity/popcorn/internal/waiver"
)

// Run drives the interactive 5-checkpoint terminal rollout wizard for non-LLM terminal users.
func Run(ctx context.Context, cfgPath string, embeddedSkill string, in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)
	if cfgPath == "" {
		cfgPath = "popcorn.yaml"
	}

	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "🍿 Welcome to Popcorn — Preventive AWS Guardrails")
		fmt.Fprintln(out, "No popcorn.yaml workspace found in this directory.")
		fmt.Fprintln(out, "  [1] Initialize zero-credential Synthetic Demo (Sandbox + Production sample CloudTrail)")
		fmt.Fprintln(out, "  [2] Initialize live AWS Organization workspace (Read-only discovery)")
		choice, err := promptLine(reader, out, "Choose 1 or 2, or press Enter to pause: ")
		if err != nil {
			return err
		}
		choice = strings.TrimSpace(choice)
		if choice != "1" && choice != "2" {
			fmt.Fprintln(out, "Paused before creating a workspace.")
			return nil
		}
		isDemo := choice == "1"
		initRes, err := app.InitWorkspace(ctx, app.InitOptions{
			ConfigPath:    cfgPath,
			Demo:          isDemo,
			InstallSkill:  true,
			EmbeddedSkill: embeddedSkill,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "✓ Initialized %s\n\n", initRes.ConfigPath)
	}

	svc, err := app.Open(ctx, app.Options{
		ConfigPath:    cfgPath,
		EmbeddedSkill: embeddedSkill,
	})
	if err != nil {
		return err
	}

	for {
		st, err := svc.Status(ctx)
		if err != nil {
			return err
		}

		fmt.Fprintf(out, "\n%s\n\n", st.ProgressTrail)

		switch st.Checkpoint {
		case app.CheckpointSafetySetup:
			fmt.Fprintln(out, "Checkpoint 1 — Safety Setup (Break-Glass & Scope Discovery)")
			fmt.Fprintf(out, "  Workspace Mode: %s (Org: %s)\n", st.WorkspaceMode, nonEmpty(st.OrgID, "unconfigured"))
			fmt.Fprintf(out, "  Audit Logs:     %s (%s)\n", st.LogBackend, st.LogSource)
			fmt.Fprintln(out, "  Target Stages:")
			for _, t := range st.Ladder {
				fmt.Fprintf(out, "    • %s (%s) — %d account(s), %d available SCP slots\n", t.Name, t.AWSTargetID, len(t.Accounts), t.AvailableSlots)
			}
			fmt.Fprintln(out, "  Candidate recovery principals (access has not been tested):")
			for _, bg := range st.BreakGlass {
				fmt.Fprintf(out, "    • %s\n", bg)
			}
			ans, err := promptLine(reader, out, "Confirm these recovery roles? Enter yes, no to replace, or Enter to pause: ")
			if err != nil {
				return err
			}
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans == "n" || ans == "no" {
				custom, err := promptLine(reader, out, "Enter comma-separated break-glass IAM Role ARNs: ")
				if err != nil {
					return err
				}
				var list []string
				for _, p := range strings.Split(custom, ",") {
					if trimmed := strings.TrimSpace(p); trimmed != "" {
						list = append(list, trimmed)
					}
				}
				if len(list) == 0 {
					return nil
				}
				confirmed := true
				if err := svc.Configure(app.ConfigureUpdate{SafetyConfirmed: &confirmed, BreakGlassPrincipals: list}); err != nil {
					return err
				}
			} else if ans == "y" || ans == "yes" {
				confirmed := true
				if err := svc.Configure(app.ConfigureUpdate{SafetyConfirmed: &confirmed}); err != nil {
					return err
				}
			} else {
				fmt.Fprintln(out, "Paused before confirming recovery access.")
				return nil
			}

		case app.CheckpointScopeAndGoal:
			fmt.Fprintf(out, "Checkpoint 2 — Canary Scope & Goal-Based Starter Packs (Active Stage: %s)\n", st.ActiveTarget)
			packs := st.AvailablePacks
			if len(packs) == 0 {
				return errors.New("no starter packs available in catalog")
			}
			for i, pk := range packs {
				rec := ""
				if i == 0 {
					rec = " (Recommended)"
				}
				fmt.Fprintf(out, "  [%d] %s%s — %d Kernels\n      %s\n", i+1, pk.ID, rec, len(pk.Kernels), pk.Description)
			}
			ans, err := promptLine(reader, out, "Choose a starter pack, or press Enter to pause: ")
			if err != nil {
				return err
			}
			idx := -1
			if trimmed := strings.TrimSpace(ans); trimmed != "" {
				if n, nErr := strconv.Atoi(trimmed); nErr == nil && n >= 1 && n <= len(packs) {
					idx = n - 1
				} else {
					for pi, pk := range packs {
						if strings.EqualFold(pk.ID, trimmed) {
							idx = pi
							break
						}
					}
				}
			}
			if idx < 0 {
				fmt.Fprintln(out, "Paused without selecting a pack.")
				return nil
			}
			chosen := packs[idx]
			if err := svc.Configure(app.ConfigureUpdate{Packs: []string{chosen.ID}}); err != nil {
				return err
			}
			fmt.Fprintf(out, "✓ Selected pack %s for stage %s. Running single-pass CloudTrail simulation...\n", chosen.ID, st.ActiveTarget)

		case app.CheckpointResolveHits:
			if st.CleanRuleCount > 0 {
				fmt.Fprintf(out, "✓ %d clean guardrail(s) verified and auto-queued.\n\n", st.CleanRuleCount)
			}
			card := st.NextConflictCard
			if card == nil {
				return errors.New("unexpected nil conflict card at Checkpoint 4")
			}
			fmt.Fprintf(out, "┌─ Conflict Card %d of %d: %s (%s · %s)\n", card.CardIndex, card.TotalCards, card.KernelID, strings.ToUpper(card.Target), card.Confidence)
			fmt.Fprintf(out, "│  %s\n", card.Title)
			fmt.Fprintf(out, "│  Verdict: %s — %s\n", card.Verdict, card.Summary)
			if len(card.SuggestedPrincipals) > 0 {
				fmt.Fprintf(out, "│  Matched Principal(s): %s\n", strings.Join(card.SuggestedPrincipals, ", "))
			}
			for _, footgun := range card.KnownFootguns {
				fmt.Fprintf(out, "│  Footgun: %s\n", footgun)
			}
			fmt.Fprintln(out, "└──────────────────────────────────────────────────────────")
			for _, opt := range card.Options {
				fmt.Fprintf(out, "  [%d] %s — %s\n", opt.Number, opt.Label, opt.Description)
			}
			ans, err := promptLine(reader, out, "Choose a decision, or press Enter to pause: ")
			if err != nil {
				return err
			}
			optNum, err := strconv.Atoi(strings.TrimSpace(ans))
			if err != nil || optNum < 1 || optNum > len(card.Options) {
				fmt.Fprintln(out, "Paused without recording a decision.")
				return nil
			}
			selectedOpt := card.Options[optNum-1]
			switch selectedOpt.Action {
			case "waive":
				principals := card.SuggestedPrincipals
				if len(principals) != 1 {
					principal, err := promptLine(reader, out, "One IAM principal ARN to exempt for 30 days: ")
					if err != nil {
						return err
					}
					if strings.TrimSpace(principal) == "" {
						return nil
					}
					principals = []string{strings.TrimSpace(principal)}
				}
				owner, err := promptLine(reader, out, "Waiver owner (email or team): ")
				if err != nil || strings.TrimSpace(owner) == "" {
					return err
				}
				ticket, err := promptLine(reader, out, "Tracking ticket ID: ")
				if err != nil || strings.TrimSpace(ticket) == "" {
					return err
				}
				markRev := card.Confidence != "Exact"
				w, wPath, err := svc.DraftWaiver(waiver.DraftInput{
					KernelID:   card.KernelID,
					Principals: principals,
					Owner:      strings.TrimSpace(owner),
					Ticket:     strings.TrimSpace(ticket),
				}, markRev)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "✓ Wrote 30-day waiver %s (expires %s) -> %s\n", w.ID, w.ExpiresAt, wPath)
			case "fix_or_accept":
				if err := svc.ResolveConflict(st.ActiveTarget, card.KernelID, "accept"); err != nil {
					return err
				}
				fmt.Fprintf(out, "✓ Marked %s reviewed & enabled for %s.\n", card.KernelID, st.ActiveTarget)
			case "defer":
				if err := svc.ResolveConflict(st.ActiveTarget, card.KernelID, "defer"); err != nil {
					return err
				}
				fmt.Fprintf(out, "✓ Deferred %s for stage %s.\n", card.KernelID, st.ActiveTarget)
			}

		case app.CheckpointPreflightPR:
			receipt, _, _, err := svc.PreviewReceipt(st.ActiveTarget, "", false)
			if err != nil {
				return err
			}
			fmt.Fprintln(out, receipt.FormatText())
			ans, err := promptLine(reader, out, "Write deterministic Terraform HCL module to disk? [y/N]: ")
			if err != nil {
				return err
			}
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans != "y" && ans != "yes" {
				fmt.Fprintln(out, "Paused before writing Terraform. Run `popcorn` or `popcorn compile` when ready.")
				return nil
			}
			_, written, err := svc.Compile(app.CompileRequest{TargetID: st.ActiveTarget})
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "✓ Generated %d files in %s:\n", len(written), receipt.OutputDir)
			for _, f := range written {
				fmt.Fprintf(out, "    • %s\n", f)
			}
			fmt.Fprintln(out, "Next step: commit popcorn.yaml, waivers/, and your Terraform module for PR review.")
			return nil

		case app.CheckpointRolloutLadder:
			fmt.Fprintf(out, "🍿 Welcome back! Active stage %q already has compiled Terraform guardrails.\n", st.ActiveTarget)
			var nextTarget string
			for _, t := range st.Ladder {
				status := "pending"
				if t.Compiled {
					status = fmt.Sprintf("compiled (%d guardrails)", t.SelectedCount)
				} else if nextTarget == "" && !strings.EqualFold(t.ID, st.ActiveTarget) {
					nextTarget = t.ID
				}
				fmt.Fprintf(out, "  • %s (%s): %s\n", t.Name, t.AWSTargetID, status)
			}
			if nextTarget != "" {
				fmt.Fprintf(out, "  [1] Promote %s pack to %s\n", st.ActiveTarget, nextTarget)
				fmt.Fprintf(out, "  [2] Layer another pack onto %s\n", st.ActiveTarget)
				fmt.Fprintln(out, "  [3] Exit")
				ans, err := promptLine(reader, out, "Select action [3]: ")
				if err != nil {
					return err
				}
				switch strings.TrimSpace(ans) {
				case "1":
					if err := svc.Configure(app.ConfigureUpdate{
						ActiveTarget:      nextTarget,
						PromoteFromTarget: st.ActiveTarget,
					}); err != nil {
						return err
					}
					continue
				case "2":
					tgt, _ := svc.Config.Target(st.ActiveTarget)
					tgt.Packs = nil
					tgt.Kernels = nil

					if err := svc.Config.Save(""); err != nil {
						return err
					}
					continue
				default:
					return nil
				}
			}
			return nil

		default:
			return fmt.Errorf("cannot advance interactively from checkpoint %s: %s", st.Checkpoint, st.NextPrompt)
		}
	}
}

func promptLine(r *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if err != nil && len(line) == 0 {
		return "", io.EOF
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
