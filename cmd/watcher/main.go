package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/fetch"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/lock"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/store"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

const maxSkillsPerRun = 50

func handle(ctx context.Context) error {
	st, err := store.NewAWSStore(ctx)
	if err != nil {
		return err
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	snsClient := sns.NewFromConfig(cfg)
	topicARN := os.Getenv("SNS_TOPIC_ARN")

	orgs, err := st.ListOrgs(ctx)
	if err != nil {
		return err
	}

	processed := 0
	for _, org := range orgs {
		skills, err := st.ListSkills(ctx, org.OrgID)
		if err != nil {
			continue
		}
		for _, sk := range skills {
			if processed >= maxSkillsPerRun {
				return nil
			}
			processed++
			checkSkill(ctx, st, snsClient, topicARN, sk)
		}
	}
	return nil
}

func checkSkill(ctx context.Context, st store.Store, snsClient *sns.Client, topicARN string, sk store.Skill) {
	tmp, err := os.MkdirTemp("", "tripwire-watch-*")
	if err != nil {
		return
	}
	defer os.RemoveAll(tmp)

	if err := fetch.FetchToDir(sk.SourceURL, tmp); err != nil {
		return
	}
	treeHash, files, err := lock.ComputeTree(tmp)
	if err != nil {
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	sk.LastCheckedAt = now
	sk.LastTreeHash = treeHash

	if treeHash == sk.PinnedTreeHash {
		sk.Status = "ok"
		_ = st.PutSkill(ctx, sk)
		return
	}

	findings, _, err := scan.ScanPaths([]string{tmp}, "")
	if err != nil {
		return
	}
	sum := scan.Summarize(findings)
	sumBytes, _ := json.Marshal(sum)
	sk.FindingsSummary = string(sumBytes)

	snapBytes, _ := json.Marshal(map[string]any{
		"treeHash": treeHash,
		"files":    files,
		"findings": findings,
	})
	snapKey := fmt.Sprintf("snapshots/%s/%s/%d.json", sk.OrgID, sk.SkillID, time.Now().Unix())
	_ = st.PutObject(ctx, snapKey, snapBytes)
	sk.SnapshotKey = snapKey

	rugPull := false
	for _, f := range findings {
		if scan.SeverityAtOrAbove(f.Severity, scan.SeverityHigh) ||
			strings.HasPrefix(f.RuleID, "unicode-") ||
			strings.HasPrefix(f.RuleID, "encoded-") {
			rugPull = true
			break
		}
	}

	evType := "drift"
	sev := "medium"
	sk.Status = "drifted"
	if rugPull {
		evType = "rug_pull"
		sev = "critical"
		sk.Status = "rug_pull_suspected"
	}

	_ = st.PutSkill(ctx, sk)
	_ = st.PutEvent(ctx, store.Event{
		OrgID:    sk.OrgID,
		Type:     evType,
		Severity: sev,
		Details:  fmt.Sprintf(`{"skillId":%q,"sourceUrl":%q,"treeHash":%q}`, sk.SkillID, sk.SourceURL, treeHash),
	})

	if rugPull && topicARN != "" {
		msg := fmt.Sprintf("RUG-PULL SUSPECTED for skill %s (%s)\nNew treeHash: %s\nFindings: critical=%d high=%d medium=%d",
			sk.SkillID, sk.SourceURL, treeHash, sum.Critical, sum.High, sum.Medium)
		_, _ = snsClient.Publish(ctx, &sns.PublishInput{
			TopicArn: aws.String(topicARN),
			Subject:  aws.String("Tripwire Alert: RUG-PULL SUSPECTED"),
			Message:  aws.String(msg),
		})
	}
	if wh := os.Getenv("ALERT_WEBHOOK_URL"); rugPull && wh != "" {
		payload, _ := json.Marshal(map[string]string{"text": "Tripwire Alert: RUG-PULL SUSPECTED - " + sk.SourceURL})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, wh, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req); err == nil {
			resp.Body.Close()
		}
	}
}

func main() {
	lambda.Start(handle)
}
