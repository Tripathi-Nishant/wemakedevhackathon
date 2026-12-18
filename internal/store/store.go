package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type Org struct {
	OrgID      string `dynamodbav:"orgId" json:"orgId"`
	Name       string `dynamodbav:"name" json:"name"`
	APIKeyHash string `dynamodbav:"apiKeyHash" json:"-"`
	PolicyYAML string `dynamodbav:"policyYaml" json:"policyYaml"`
	CreatedAt  string `dynamodbav:"createdAt" json:"createdAt"`
}

type Skill struct {
	OrgID           string `dynamodbav:"orgId" json:"orgId"`
	SkillID         string `dynamodbav:"skillId" json:"skillId"`
	SourceURL       string `dynamodbav:"sourceUrl" json:"sourceUrl"`
	PinnedTreeHash  string `dynamodbav:"pinnedTreeHash" json:"pinnedTreeHash"`
	LastTreeHash    string `dynamodbav:"lastTreeHash" json:"lastTreeHash"`
	LastCheckedAt   string `dynamodbav:"lastCheckedAt" json:"lastCheckedAt"`
	Status          string `dynamodbav:"status" json:"status"`
	SnapshotKey     string `dynamodbav:"snapshotKey" json:"snapshotKey"`
	FindingsSummary string `dynamodbav:"findingsSummary" json:"findingsSummary"`
}

type Event struct {
	OrgID    string `dynamodbav:"orgId" json:"orgId"`
	SortKey  string `dynamodbav:"sk" json:"id"`
	Type     string `dynamodbav:"type" json:"type"`
	Severity string `dynamodbav:"severity" json:"severity"`
	Details  string `dynamodbav:"details" json:"details"`
	TTL      int64  `dynamodbav:"ttl" json:"-"`
}

type Store interface {
	PutOrg(ctx context.Context, org Org) error
	GetOrgByKeyHash(ctx context.Context, keyHash string) (*Org, error)
	UpdateOrgPolicy(ctx context.Context, orgID, policyYAML string) error
	ListOrgs(ctx context.Context) ([]Org, error)

	PutSkill(ctx context.Context, s Skill) error
	ListSkills(ctx context.Context, orgID string) ([]Skill, error)
	DeleteSkill(ctx context.Context, orgID, skillID string) error

	PutEvent(ctx context.Context, ev Event) error
	ListEvents(ctx context.Context, orgID, evType, severity string, limit int) ([]Event, error)

	PutObject(ctx context.Context, key string, data []byte) error
	GetObject(ctx context.Context, key string) ([]byte, error)
}

type AWSStore struct {
	ddb         *dynamodb.Client
	s3          *s3.Client
	orgsTable   string
	skillsTable string
	eventsTable string
	bucket      string
}

func NewAWSStore(ctx context.Context) (*AWSStore, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	return &AWSStore{
		ddb:         dynamodb.NewFromConfig(cfg),
		s3:          s3.NewFromConfig(cfg),
		orgsTable:   os.Getenv("ORGS_TABLE"),
		skillsTable: os.Getenv("SKILLS_TABLE"),
		eventsTable: os.Getenv("EVENTS_TABLE"),
		bucket:      os.Getenv("DATA_BUCKET"),
	}, nil
}

func (a *AWSStore) PutOrg(ctx context.Context, org Org) error {
	item, err := attributevalue.MarshalMap(org)
	if err != nil {
		return err
	}
	_, err = a.ddb.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &a.orgsTable,
		Item:      item,
	})
	return err
}

func (a *AWSStore) GetOrgByKeyHash(ctx context.Context, keyHash string) (*Org, error) {
	// Small org count in hackathon; scan with filter.
	out, err := a.ddb.Scan(ctx, &dynamodb.ScanInput{
		TableName:        &a.orgsTable,
		FilterExpression: aws.String("apiKeyHash = :h"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":h": &types.AttributeValueMemberS{Value: keyHash},
		},
	})
	if err != nil {
		return nil, err
	}
	if len(out.Items) == 0 {
		return nil, errors.New("not found")
	}
	var org Org
	if err := attributevalue.UnmarshalMap(out.Items[0], &org); err != nil {
		return nil, err
	}
	return &org, nil
}

func (a *AWSStore) UpdateOrgPolicy(ctx context.Context, orgID, policyYAML string) error {
	_, err := a.ddb.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &a.orgsTable,
		Key: map[string]types.AttributeValue{
			"orgId": &types.AttributeValueMemberS{Value: orgID},
		},
		UpdateExpression: aws.String("SET policyYaml = :p"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":p": &types.AttributeValueMemberS{Value: policyYAML},
		},
	})
	return err
}

func (a *AWSStore) ListOrgs(ctx context.Context) ([]Org, error) {
	out, err := a.ddb.Scan(ctx, &dynamodb.ScanInput{TableName: &a.orgsTable})
	if err != nil {
		return nil, err
	}
	var orgs []Org
	if err := attributevalue.UnmarshalListOfMaps(out.Items, &orgs); err != nil {
		return nil, err
	}
	return orgs, nil
}

func (a *AWSStore) PutSkill(ctx context.Context, s Skill) error {
	item, err := attributevalue.MarshalMap(s)
	if err != nil {
		return err
	}
	_, err = a.ddb.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &a.skillsTable,
		Item:      item,
	})
	return err
}

func (a *AWSStore) ListSkills(ctx context.Context, orgID string) ([]Skill, error) {
	out, err := a.ddb.Query(ctx, &dynamodb.QueryInput{
		TableName:              &a.skillsTable,
		KeyConditionExpression: aws.String("orgId = :o"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":o": &types.AttributeValueMemberS{Value: orgID},
		},
	})
	if err != nil {
		return nil, err
	}
	var skills []Skill
	if err := attributevalue.UnmarshalListOfMaps(out.Items, &skills); err != nil {
		return nil, err
	}
	return skills, nil
}

func (a *AWSStore) DeleteSkill(ctx context.Context, orgID, skillID string) error {
	_, err := a.ddb.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &a.skillsTable,
		Key: map[string]types.AttributeValue{
			"orgId":   &types.AttributeValueMemberS{Value: orgID},
			"skillId": &types.AttributeValueMemberS{Value: skillID},
		},
	})
	return err
}

func (a *AWSStore) PutEvent(ctx context.Context, ev Event) error {
	if ev.SortKey == "" {
		ev.SortKey = fmt.Sprintf("%s#%d", time.Now().UTC().Format(time.RFC3339Nano), time.Now().UnixNano()%10000)
	}
	if ev.TTL == 0 {
		ev.TTL = time.Now().Add(30 * 24 * time.Hour).Unix()
	}
	if len(ev.Details) > 4096 {
		ev.Details = ev.Details[:4096]
	}
	item, err := attributevalue.MarshalMap(ev)
	if err != nil {
		return err
	}
	_, err = a.ddb.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &a.eventsTable,
		Item:      item,
	})
	return err
}

func (a *AWSStore) ListEvents(ctx context.Context, orgID, evType, severity string, limit int) ([]Event, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	out, err := a.ddb.Query(ctx, &dynamodb.QueryInput{
		TableName:              &a.eventsTable,
		KeyConditionExpression: aws.String("orgId = :o"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":o": &types.AttributeValueMemberS{Value: orgID},
		},
		ScanIndexForward: aws.Bool(false),
		Limit:            aws.Int32(int32(limit)),
	})
	if err != nil {
		return nil, err
	}
	var all []Event
	if err := attributevalue.UnmarshalListOfMaps(out.Items, &all); err != nil {
		return nil, err
	}
	var filtered []Event
	for _, ev := range all {
		if evType != "" && ev.Type != evType {
			continue
		}
		if severity != "" && ev.Severity != severity {
			continue
		}
		filtered = append(filtered, ev)
	}
	_ = strconv.Itoa(limit)
	return filtered, nil
}

func (a *AWSStore) PutObject(ctx context.Context, key string, data []byte) error {
	_, err := a.s3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &a.bucket,
		Key:    &key,
		Body:   bytes.NewReader(data),
	})
	return err
}

func (a *AWSStore) GetObject(ctx context.Context, key string) ([]byte, error) {
	out, err := a.s3.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &a.bucket,
		Key:    &key,
	})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(out.Body)
}
