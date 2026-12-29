import * as aws from '@pulumi/aws';
import * as pulumi from '@pulumi/pulumi';

import { boxSsh, oidcAccess, policyJson } from './access';
import { createNetwork } from './network';
import {
  boxIdentityPolicy,
  fleetControlPolicy,
  fleetBoxTrustPolicy,
  fleetHostPolicy,
  cloudBoxRoleName,
  disksControlPolicy,
  parameterStorePolicies,
  permissionsPolicy,
  snapshotsBoxPolicy,
  snapshotsBucketPolicy,
  snapshotsControlPolicy,
  SNAPSHOTS_NONCURRENT_DAYS,
} from './tesser-policy';

const ISSUER_HOST = 'api.tesser.sh';
const ACTUATOR_IMAGE = 'public.ecr.aws/tesser/actuator@sha256:fac50277eb88a39d34d03661b3b4397e534ffad5d5800997bdd01afb5dff9d5b';
const MESH_PORT = 14650;
const LAST_MOVE_PORT = 14655;
const HOST_MESH_PORTS = { from: 22000, to: 23999 };
const WG_PORT = 51820;
const ZONES: Record<string, string[]> = { 'us-east-1': ['use1-az1', 'use1-az2', 'use1-az4'], 'us-west-2': ['usw2-az1', 'usw2-az2', 'usw2-az3'] };

const cfg = new pulumi.Config();
const orgId = cfg.require('orgId');
const imageOwner = cfg.get('imageOwner') ?? '131798513069';
const parameterStore = cfg.getBoolean('parameterStore') ?? false;
const signsDisks = cfg.getBoolean('signsDisks') ?? false;
const tags = cfg.getObject<Record<string, string>>('tags') ?? {};
const region = aws.config.requireRegion();

const provider = new aws.Provider(
  'tesser',
  {
    region: region as aws.Region,
    allowedAccountIds: cfg.getObject<string[]>('allowedAccountIds'),
    defaultTags: { tags: cfg.getObject<Record<string, string>>('extraTags') ?? {} },
  },
  { aliases: [{ name: 'devboxes-provider' }] }
);
const accountId = aws.getCallerIdentityOutput({}, { provider }).accountId;

if (cfg.get('azId') !== undefined) throw new Error('tesser:azId is now tesser:azIds, a list; put your azId first so its subnet stays');
const azIds = cfg.getObject<string[]>('azIds') ?? ZONES[region];
if (azIds === undefined) throw new Error(`set tesser:azIds to ${region}'s zone ids (pulumi config set --path 'tesser:azIds[0]' <id>), e.g. from aws ec2 describe-availability-zones`);
const { vpcId, subnetIds } = createNetwork({ orgId, region, cidr: cfg.get('cidr') ?? '10.73.0.0/16', azIds }, provider);

const sg = new aws.ec2.SecurityGroup(
  'tesser',
  { vpcId, description: `tesser boxes of ${orgId}`, tags: { Name: 'tesser-boxes', 'tesser:org': orgId } },
  { provider }
);
new aws.vpc.SecurityGroupIngressRule(
  'tesser-mesh',
  {
    securityGroupId: sg.id,
    referencedSecurityGroupId: sg.id,
    ipProtocol: 'tcp',
    fromPort: MESH_PORT,
    toPort: LAST_MOVE_PORT,
    description: 'mesh, door and moves',
  },
  { provider }
);
new aws.vpc.SecurityGroupIngressRule(
  'tesser-host-mesh',
  {
    securityGroupId: sg.id,
    referencedSecurityGroupId: sg.id,
    ipProtocol: 'tcp',
    fromPort: HOST_MESH_PORTS.from,
    toPort: HOST_MESH_PORTS.to,
    description: 'fleet microvm mesh ports',
  },
  { provider }
);
new aws.vpc.SecurityGroupIngressRule(
  'tesser-wireguard',
  {
    securityGroupId: sg.id,
    referencedSecurityGroupId: sg.id,
    ipProtocol: 'udp',
    fromPort: WG_PORT,
    toPort: WG_PORT,
    description: 'fleet hosts',
  },
  { provider }
);
new aws.vpc.SecurityGroupEgressRule(
  'tesser-out',
  { securityGroupId: sg.id, ipProtocol: '-1', cidrIpv4: '0.0.0.0/0' },
  { provider }
);

const snapshots = new aws.s3.Bucket(
  'tesser-snapshots',
  { bucket: `tesser-snapshots-${orgId.replace('_', '-')}`, forceDestroy: false },
  { provider }
);
new aws.s3.BucketPublicAccessBlock(
  'tesser-snapshots',
  {
    bucket: snapshots.id,
    blockPublicAcls: true,
    blockPublicPolicy: true,
    ignorePublicAcls: true,
    restrictPublicBuckets: true,
  },
  { provider }
);
new aws.s3.BucketServerSideEncryptionConfiguration(
  'tesser-snapshots',
  { bucket: snapshots.id, rules: [{ applyServerSideEncryptionByDefault: { sseAlgorithm: 'AES256' } }] },
  { provider }
);
const versioning = new aws.s3.BucketVersioning(
  'tesser-snapshots',
  { bucket: snapshots.id, versioningConfiguration: { status: 'Enabled' } },
  { provider }
);
new aws.s3.BucketLifecycleConfiguration(
  'tesser-snapshots',
  {
    bucket: snapshots.id,
    rules: [
      { id: 'abort-uploads', status: 'Enabled', filter: { prefix: '' }, abortIncompleteMultipartUpload: { daysAfterInitiation: 1 } },
      {
        id: 'expire-noncurrent',
        status: 'Enabled',
        filter: { prefix: '' },
        noncurrentVersionExpiration: { noncurrentDays: SNAPSHOTS_NONCURRENT_DAYS },
        expiration: { expiredObjectDeleteMarker: true },
      },
    ],
  },
  { provider, dependsOn: [versioning] }
);
new aws.s3.BucketPolicy(
  'tesser-snapshots',
  { bucket: snapshots.id, policy: snapshots.bucket.apply((b) => JSON.stringify(snapshotsBucketPolicy(b, orgId))) },
  { provider }
);

const hostRole = new aws.iam.Role(
  'tesser-host',
  {
    name: 'tesser-host',
    assumeRolePolicy: JSON.stringify({
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }],
    }),
  },
  { provider }
);
const boxRoleName = cloudBoxRoleName(orgId);
const boxRole = new aws.iam.Role(
  'tesser-box',
  {
    name: boxRoleName,
    assumeRolePolicy: hostRole.arn.apply((arn) => JSON.stringify(fleetBoxTrustPolicy(arn))),
  },
  { provider }
);
new aws.iam.RolePolicyAttachment(
  'tesser-box-ssm',
  { role: boxRole.name, policyArn: aws.iam.ManagedPolicy.AmazonSSMManagedInstanceCore },
  { provider }
);
new aws.iam.RolePolicy(
  'tesser-box-identity',
  { role: boxRole.id, policy: JSON.stringify(boxIdentityPolicy(`https://${ISSUER_HOST}`)) },
  { provider }
);
const boxSnapshots = (dependsOn: pulumi.Resource[]) =>
  new aws.iam.RolePolicy(
    'tesser-box-snapshots',
    {
      role: boxRole.id,
      policy: snapshots.bucket.apply((bucket) => JSON.stringify(snapshotsBoxPolicy({ bucket, orgId, region, kmsKey: null, disks: !signsDisks }))),
    },
    { provider, dependsOn }
  );
const boxProfile = new aws.iam.InstanceProfile(
  'tesser-box',
  { name: boxRoleName, role: boxRole.name },
  { provider }
);

const boxesPolicy = pulumi.all([accountId, pulumi.all(subnetIds), sg.id]).apply(([a, subnets, group]) =>
      JSON.stringify(
        permissionsPolicy({
          region,
          accountId: a,
          orgId,
          boxRole: boxRoleName,
          image: { owner: imageOwner },
          tagKeys: Object.keys(tags),
          subnetIds: subnets,
          securityGroupId: group,
        })
      )
    );

const snapshotsPolicy = snapshots.bucket.apply((bucket) => JSON.stringify(snapshotsControlPolicy({ bucket, orgId })));

new aws.iam.RolePolicyAttachment(
  'tesser-host-ssm',
  { role: hostRole.name, policyArn: aws.iam.ManagedPolicy.AmazonSSMManagedInstanceCore },
  { provider }
);
new aws.iam.RolePolicy(
  'tesser-host',
  {
    role: hostRole.id,
    policy: pulumi.all([snapshots.bucket, accountId]).apply(([bucket, a]) =>
      JSON.stringify(fleetHostPolicy({ cellUrl: `https://${ISSUER_HOST}`, bucket, region, kmsKey: null, accountId: a, boxRole: boxRoleName }))
    ),
  },
  { provider }
);
const hostProfile = new aws.iam.InstanceProfile('tesser-host', { name: hostRole.name, role: hostRole.name }, { provider });
const fleetPolicy = pulumi.all([accountId, hostRole.arn]).apply(([a, hostRoleArn]) =>
      JSON.stringify(fleetControlPolicy({ region, accountId: a, orgId, hostRoleArn, imageOwner }))
    );

const actuatorRole = new aws.iam.Role(
  'tesser-actuator',
  {
    name: 'tesser-actuator',
    assumeRolePolicy: accountId.apply((a) =>
      JSON.stringify({
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { Service: 'ecs-tasks.amazonaws.com' },
            Action: 'sts:AssumeRole',
            Condition: { StringEquals: { 'aws:SourceAccount': a }, ArnLike: { 'aws:SourceArn': `arn:aws:ecs:${region}:${a}:*` } },
          },
        ],
      })
    ),
  },
  { provider }
);
new aws.iam.RolePolicy('tesser-actuator-boxes', { role: actuatorRole.id, policy: boxesPolicy }, { provider });
new aws.iam.RolePolicy('tesser-actuator-snapshots', { role: actuatorRole.id, policy: snapshotsPolicy }, { provider });
const disksPolicy = new aws.iam.RolePolicy(
  'tesser-actuator-disks',
  {
    role: actuatorRole.id,
    policy: pulumi.all([snapshots.bucket, vpcId]).apply(([bucket, vpc]) => JSON.stringify(disksControlPolicy({ bucket, orgId, region, vpcId: vpc, kmsKey: null }))),
  },
  { provider, protect: signsDisks }
);
new aws.iam.RolePolicy('tesser-actuator-fleet', { role: actuatorRole.id, policy: fleetPolicy }, { provider });
const actuatorLog = new aws.cloudwatch.LogGroup('tesser-actuator', { name: '/tesser/actuator', retentionInDays: 365 }, { provider });
new aws.iam.RolePolicy(
  'tesser-actuator-identity',
  {
    role: actuatorRole.id,
    policy: pulumi.jsonStringify({
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Action: 'sts:GetWebIdentityToken',
          Resource: '*',
          Condition: {
            'ForAllValues:StringEquals': { 'sts:IdentityTokenAudience': `https://${ISSUER_HOST}` },
            NumericLessThanEquals: { 'sts:DurationSeconds': '300' },
            StringEquals: { 'sts:SigningAlgorithm': 'RS256' },
          },
        },
        { Effect: 'Deny', Action: 'logs:*', Resource: [actuatorLog.arn, pulumi.interpolate`${actuatorLog.arn}:*`] },
      ],
    }),
  },
  { provider }
);

if (parameterStore) {
  const env = accountId.apply((a) => parameterStorePolicies({ region, accountId: a, orgId }));
  new aws.iam.RolePolicy('tesser-actuator-env', { role: actuatorRole.id, policy: env.apply((p) => JSON.stringify(p.control)) }, { provider });
  new aws.iam.RolePolicy('tesser-box-env', { role: boxRole.id, policy: env.apply((p) => JSON.stringify(p.box)) }, { provider });
}

const actuatorExec = new aws.iam.Role(
  'tesser-actuator-exec',
  { name: 'tesser-actuator-exec', assumeRolePolicy: actuatorRole.assumeRolePolicy },
  { provider }
);
new aws.iam.RolePolicy(
  'tesser-actuator-exec',
  {
    role: actuatorExec.id,
    policy: pulumi.jsonStringify({
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: ['logs:CreateLogStream', 'logs:PutLogEvents'], Resource: pulumi.interpolate`${actuatorLog.arn}:log-stream:*` }],
    }),
  },
  { provider }
);
const actuatorSg = new aws.ec2.SecurityGroup(
  'tesser-actuator',
  { vpcId, description: 'tesser actuator: no inbound, https out', tags: { Name: 'tesser-actuator', 'tesser:org': orgId } },
  { provider }
);
new aws.vpc.SecurityGroupEgressRule(
  'tesser-actuator-https',
  { securityGroupId: actuatorSg.id, ipProtocol: 'tcp', fromPort: 443, toPort: 443, cidrIpv4: '0.0.0.0/0' },
  { provider }
);
const actuatorConfig = pulumi.jsonStringify({
  kind: 'selfHost',
  cellUrl: `https://${ISSUER_HOST}`,
  orgId,
  accountId,
  region,
  vpcId,
  subnetIds,
  securityGroupId: sg.id,
  box: { image: { owner: imageOwner }, instanceProfile: boxRoleName },
  fleet: { image: { owner: imageOwner }, instanceProfileArn: hostProfile.arn },
  snapshots: { bucket: snapshots.bucket },
  signsDisks,
  parameterStore,
  tags,
  limits: { maxInstances: 50, mutationsPerMinute: 300, launchesPerHour: 120 },
});
const actuatorTask = new aws.ecs.TaskDefinition(
  'tesser-actuator',
  {
    family: 'tesser-actuator',
    requiresCompatibilities: ['FARGATE'],
    networkMode: 'awsvpc',
    cpu: '256',
    memory: '512',
    runtimePlatform: { cpuArchitecture: 'ARM64', operatingSystemFamily: 'LINUX' },
    taskRoleArn: actuatorRole.arn,
    executionRoleArn: actuatorExec.arn,
    containerDefinitions: pulumi.jsonStringify([
      {
        name: 'actuator',
        image: ACTUATOR_IMAGE,
        essential: true,
        readonlyRootFilesystem: true,
        stopTimeout: 120,
        ...(signsDisks ? { healthCheck: { command: ['CMD', '/healthy'], interval: 5, timeout: 4, retries: 10, startPeriod: 120 } } : {}),
        environment: [
          { name: 'ACTUATOR_CONFIG', value: actuatorConfig },
          { name: 'AWS_REGION', value: region },
        ],
        logConfiguration: {
          logDriver: 'awslogs',
          options: { 'awslogs-group': actuatorLog.name, 'awslogs-region': region, 'awslogs-stream-prefix': 'actuator', mode: 'blocking' },
        },
      },
    ]),
  },
  { provider }
);
const actuatorCluster = new aws.ecs.Cluster('tesser-actuator', { name: 'tesser-actuator' }, { provider });
const actuator = new aws.ecs.Service(
  'tesser-actuator',
  {
    name: 'actuator',
    cluster: actuatorCluster.arn,
    taskDefinition: actuatorTask.arn,
    desiredCount: 1,
    launchType: 'FARGATE',
    deploymentMinimumHealthyPercent: 100,
    deploymentMaximumPercent: 200,
    deploymentCircuitBreaker: { enable: true, rollback: true },
    networkConfiguration: { subnets: subnetIds, securityGroups: [actuatorSg.id], assignPublicIp: false },
    waitForSteadyState: true,
  },
  { provider, dependsOn: signsDisks ? [disksPolicy] : [disksPolicy, boxSnapshots([])] }
);
if (signsDisks) boxSnapshots([actuator]);

const ssh = boxSsh({ region, accountId, orgId });
const memberAccess = new aws.iam.Policy(
  'tesser-member-access',
  { name: 'tesser-member-access', description: `ssh to ${orgId}'s tesser boxes`, policy: policyJson(ssh) },
  { provider }
);

// tesser-sh's repos use GitHub's immutable subjects (repo:<owner>@<id>/<repo>@<id>:...); most orgs use repo:<owner>/<repo>:...
const github = cfg.getObject<{ subjects: string[]; providerArn?: string }>('githubActions');
const githubActionsRoleArn =
  github &&
  oidcAccess(
    'github-actions',
    {
      issuerUrl: 'https://token.actions.githubusercontent.com',
      audience: 'sts.amazonaws.com',
      subjects: github.subjects,
      providerArn: github.providerArn,
    },
    { provider, statements: ssh }
  );

const agent = cfg.getObject<{ issuerUrl: string; audience: string; subjectLike: string[] }>('cloudAgent');
const cloudAgentRoleArn = agent && oidcAccess('cloud-agent', agent, { provider, statements: ssh });

const cursorTeamId = cfg.get('cursorTeamId');
const cursorRoleArn =
  cursorTeamId &&
  oidcAccess('cursor', { issuerUrl: 'https://api.cursor.com', audience: 'sts.amazonaws.com', subjects: [`team_id:${cursorTeamId}`] }, { provider, statements: ssh });

const members = cfg.getObject<{ issuerUrl: string; audience: string }>('members');
const membersRoleArn = members && oidcAccess('user-ssm', { ...members, subjectLike: ['*'] }, { provider, statements: ssh });

export { accountId };
export { subnetIds };
export const securityGroupId = sg.id;
export const instanceProfile = boxProfile.name;
export const snapshotsBucket = snapshots.bucket;
export const memberAccessPolicyArn = memberAccess.arn;
export const hostRoleArn = hostRole.arn;
export const accessRoleArns = { githubActions: githubActionsRoleArn, cloudAgent: cloudAgentRoleArn, cursor: cursorRoleArn, members: membersRoleArn };
export const connect = pulumi.interpolate`tesser cloud connect --account ${accountId} --actuator ${actuatorRole.name} --region ${region} --subnet ${subnetIds[0]} --sg ${sg.id} --instance-profile ${boxRoleName} --private --snapshots-bucket ${snapshots.bucket} --fleet ${hostRole.arn} --fleet-box-role ${boxRoleName}${parameterStore ? ' --env parameter-store' : ''}${members ? pulumi.interpolate` --oidc-issuer ${members.issuerUrl} --oidc-client-id ${members.audience}` : ''}`;
