"""Algorithms read from configuration at run time, and variables that only look like it."""

import configparser
import hashlib
import os

from django.conf import settings

from .config import TOKEN_DIGEST

HASH_FROM_ENV = os.environ.get("TOKEN_HASH", "sha256")
config = configparser.ConfigParser()


def from_env(data):
    return hashlib.new(os.getenv("DIGEST", "sha256"), data)  # unresolved origin: configuration


def from_module_env(data):
    return hashlib.new(HASH_FROM_ENV, data)  # unresolved origin: configuration


def from_django(data):
    return hashlib.new(settings.TOKEN_DIGEST, data)  # unresolved origin: configuration


def from_ini(data):
    name = config.get("crypto", "digest")
    return hashlib.new(name, data)  # unresolved origin: configuration


def from_other_module(data):
    return hashlib.new(TOKEN_DIGEST, data)  # unresolved origin: configuration


ROTATION = ["sha256", "sha512"]


def from_a_list(data, i):
    return hashlib.new(ROTATION[i], data)  # unresolved
