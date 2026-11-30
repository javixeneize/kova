/**
 * AWS CDK (TypeScript) example attaching Kova Lambda Layers to Python, Node.js,
 * and Java Lambda functions with zero application code changes.
 *
 * Build the Layer ZIPs first:
 *   python3 serverless/build-layers.py --runtime all
 */
import * as path from 'node:path';
import * as cdk from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { Construct } from 'constructs';

export interface KovaLambdaStackProps extends cdk.StackProps {
  kovaCollectorUrl: string;
  kovaToken?: string;
  kovaMode?: 'report' | 'block';
}

export class KovaLambdaStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: KovaLambdaStackProps) {
    super(scope, id, props);

    const layersDir = path.resolve(__dirname, '../../../dist/layers');
    const sharedEnv: Record<string, string> = {
      IAST_COLLECTOR: props.kovaCollectorUrl,
      IAST_MODE: props.kovaMode ?? 'report',
      IAST_OUTPUT: '/dev/null',
      IAST_FLUSH_TIMEOUT_MS: '1500',
      ...(props.kovaToken ? { IAST_TOKEN: props.kovaToken } : {}),
    };

    const pythonLayer = new lambda.LayerVersion(this, 'KovaPythonLayer', {
      code: lambda.Code.fromAsset(path.join(layersDir, 'kova-python-layer.zip')),
      compatibleRuntimes: [lambda.Runtime.PYTHON_3_11, lambda.Runtime.PYTHON_3_12, lambda.Runtime.PYTHON_3_13],
      description: 'Kova Python IAST + RASP agent',
    });

    const nodeLayer = new lambda.LayerVersion(this, 'KovaNodeLayer', {
      code: lambda.Code.fromAsset(path.join(layersDir, 'kova-nodejs-layer.zip')),
      compatibleRuntimes: [lambda.Runtime.NODEJS_20_X, lambda.Runtime.NODEJS_22_X],
      description: 'Kova Node.js IAST + RASP agent',
    });

    const javaLayer = new lambda.LayerVersion(this, 'KovaJavaLayer', {
      code: lambda.Code.fromAsset(path.join(layersDir, 'kova-java-layer.zip')),
      compatibleRuntimes: [lambda.Runtime.JAVA_17, lambda.Runtime.JAVA_21],
      description: 'Kova Java -javaagent shaded JAR',
    });

    // Python Lambda (zero code changes)
    new lambda.Function(this, 'OrdersPythonFn', {
      functionName: 'orders-python-api',
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'app.handler',
      code: lambda.Code.fromAsset('./python-app'),
      layers: [pythonLayer],
      environment: {
        ...sharedEnv,
        AWS_LAMBDA_EXEC_WRAPPER: '/opt/kova-lambda-wrapper',
      },
    });

    // Node.js Lambda (zero code changes)
    new lambda.Function(this, 'CatalogNodeFn', {
      functionName: 'catalog-node-api',
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset('./node-app'),
      layers: [nodeLayer],
      environment: {
        ...sharedEnv,
        AWS_LAMBDA_EXEC_WRAPPER: '/opt/kova-lambda-wrapper',
      },
    });

    // Java Lambda with SnapStart (zero code changes)
    const javaFn = new lambda.Function(this, 'PaymentsJavaFn', {
      functionName: 'payments-java-api',
      runtime: lambda.Runtime.JAVA_21,
      handler: 'com.example.PaymentsHandler::handleRequest',
      code: lambda.Code.fromAsset('./java-app/target/payments-lambda.jar'),
      layers: [javaLayer],
      snapStart: lambda.SnapStartConf.ON_PUBLISHED_VERSIONS,
      environment: {
        ...sharedEnv,
        JAVA_TOOL_OPTIONS: '-javaagent:/opt/kova/kova-agent.jar',
      },
    });

    new lambda.Alias(this, 'PaymentsJavaLiveAlias', {
      aliasName: 'live',
      version: javaFn.currentVersion,
    });
  }
}
