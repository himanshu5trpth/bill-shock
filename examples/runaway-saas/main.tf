resource "aws_s3_bucket" "uploads" {
  bucket = "runaway-saas-uploads"
}

resource "aws_lambda_function" "thumbnailer" {
  function_name = "thumbnailer"
  role          = aws_iam_role.lambda.arn
  handler       = "index.handler"
  runtime       = "python3.11"
  environment {
    variables = {
      OUTPUT_BUCKET = aws_s3_bucket.uploads.id
    }
  }
}

resource "aws_s3_bucket_notification" "upload_trigger" {
  bucket = aws_s3_bucket.uploads.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.thumbnailer.arn
    events              = ["s3:ObjectCreated:*"]
  }
}

resource "google_cloud_run_v2_service" "web" {
  name     = "runaway-web"
  location = "us-central1"
  template {
    containers {
      image = "gcr.io/runaway/web:latest"
    }
  }
}

resource "aws_nat_gateway" "egress" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
}

resource "aws_cloudwatch_log_group" "api_logs" {
  name = "/aws/lambda/thumbnailer"
}
