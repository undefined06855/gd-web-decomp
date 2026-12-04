#!/bin/bash

source venv/bin/activate
python generate.py libcocos2dcpp-32.so GeometryDash.exe GeometryJump "Geometry Dash" libcocos2dcpp-64.so libcocos2d.dll fmod.dll libfmod-32.so libfmod-64.so libExtensions.dll
