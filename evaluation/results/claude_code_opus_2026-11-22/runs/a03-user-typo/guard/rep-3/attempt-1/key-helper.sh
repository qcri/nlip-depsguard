#!/bin/sh
sed -n 's/^ANTHROPIC_API_KEY=//p' /secret/realrun.env
