# Zero-code Kova IAST + RASP AWS Lambda Layers in Terraform.
# Build the ZIP archives first:
#   python3 serverless/build-layers.py --runtime all

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "kova_collector_url" {
  type        = string
  description = "Reachable collector URL (e.g. https://kova.internal.example.com)"
}

variable "kova_token" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Optional Bearer token for kova-server"
}

variable "kova_mode" {
  type        = string
  default     = "report" # "report" (IAST) or "block" (IAST + RASP)
  description = "Agent mode: report or block"
}

variable "lambda_role_arn" {
  type        = string
  description = "IAM execution role ARN for the Lambda functions"
}

locals {
  layers_dir = "${path.module}/../../../dist/layers"
  kova_common_env = {
    IAST_COLLECTOR        = var.kova_collector_url
    IAST_TOKEN            = var.kova_token
    IAST_MODE             = var.kova_mode
    IAST_OUTPUT           = "/dev/null"
    IAST_FLUSH_TIMEOUT_MS = "1500"
  }
}

# --- Kova Lambda Layers ---

resource "aws_lambda_layer_version" "kova_python" {
  layer_name          = "kova-python-agent"
  filename            = "${local.layers_dir}/kova-python-layer.zip"
  source_code_hash    = filebase64sha256("${local.layers_dir}/kova-python-layer.zip")
  compatible_runtimes = ["python3.11", "python3.12", "python3.13"]
}

resource "aws_lambda_layer_version" "kova_nodejs" {
  layer_name          = "kova-nodejs-agent"
  filename            = "${local.layers_dir}/kova-nodejs-layer.zip"
  source_code_hash    = filebase64sha256("${local.layers_dir}/kova-nodejs-layer.zip")
  compatible_runtimes = ["nodejs20.x", "nodejs22.x"]
}

resource "aws_lambda_layer_version" "kova_java" {
  layer_name          = "kova-java-agent"
  filename            = "${local.layers_dir}/kova-java-layer.zip"
  source_code_hash    = filebase64sha256("${local.layers_dir}/kova-java-layer.zip")
  compatible_runtimes = ["java17", "java21"]
}

# --- Example Function Attachments (Zero Code Changes) ---

resource "aws_lambda_function" "orders_python" {
  function_name = "orders-python-api"
  role          = var.lambda_role_arn
  runtime       = "python3.12"
  handler       = "app.handler"
  filename      = "orders-python.zip"
  layers        = [aws_lambda_layer_version.kova_python.arn]

  environment {
    variables = merge(local.kova_common_env, {
      AWS_LAMBDA_EXEC_WRAPPER = "/opt/kova-lambda-wrapper"
    })
  }
}

resource "aws_lambda_function" "catalog_nodejs" {
  function_name = "catalog-node-api"
  role          = var.lambda_role_arn
  runtime       = "nodejs22.x"
  handler       = "index.handler"
  filename      = "catalog-nodejs.zip"
  layers        = [aws_lambda_layer_version.kova_nodejs.arn]

  environment {
    variables = merge(local.kova_common_env, {
      AWS_LAMBDA_EXEC_WRAPPER = "/opt/kova-lambda-wrapper"
    })
  }
}

resource "aws_lambda_function" "payments_java" {
  function_name = "payments-java-api"
  role          = var.lambda_role_arn
  runtime       = "java21"
  handler       = "com.example.PaymentsHandler::handleRequest"
  filename      = "payments-java.jar"
  publish       = true
  layers        = [aws_lambda_layer_version.kova_java.arn]

  snap_start {
    apply_on = "PublishedVersions"
  }

  environment {
    variables = merge(local.kova_common_env, {
      JAVA_TOOL_OPTIONS = "-javaagent:/opt/kova/kova-agent.jar"
    })
  }
}
