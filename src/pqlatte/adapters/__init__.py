"""Adapters: harness programs for libraries that PQLatte can load itself.

Each one runs as a separate process and speaks a harness protocol, so the core
never imports the library. They use only the standard library.
"""
