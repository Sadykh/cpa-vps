"""Conservative, lossless editing of an existing CLIProxyAPI v8 YAML file."""
from settings import require


def loopback(raw):
    try:
        import yaml
    except ImportError:
        raise ValueError("Для режима host установите python3-yaml") from None
    invalid = "Неоднозначный config.yaml. Проверьте server.host, port и management.allow-remote"
    require(len(raw) < 16 * 1024 * 1024, invalid)

    def visit(node):
        if isinstance(node, yaml.MappingNode):
            values = {}
            for k, v in node.value:
                require(isinstance(k, yaml.ScalarNode) and k.tag == "tag:yaml.org,2002:str"
                        and k.value not in values and k.value != "<<", invalid)
                values[k.value] = visit(v)
            return values
        if isinstance(node, yaml.SequenceNode):
            for value in node.value:
                visit(value)
        return node

    try:
        require(not any(isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken))
                        for t in yaml.scan(raw, Loader=yaml.SafeLoader)), invalid)
        cfg = visit(yaml.compose(raw, Loader=yaml.SafeLoader))
        address = cfg["server"]["host"]
        port = cfg["server"]["port"]
        allow = cfg["management"]["allow-remote"]
        require(port.value == "8317" and allow.value.lower() == "false" and allow.tag.endswith(":bool")
                and address.value in ("", "0.0.0.0", "127.0.0.1", "localhost", "::")
                and address.style in (None, "'", '"') and address.tag.endswith(":str"), invalid)
        if address.value == "127.0.0.1":
            return raw
        return raw[:address.start_mark.index] + '"127.0.0.1"' + raw[address.end_mark.index:]
    except (yaml.YAMLError, KeyError, TypeError, RecursionError, AttributeError):
        raise ValueError(invalid) from None
