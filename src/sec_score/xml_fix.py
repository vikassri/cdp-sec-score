from __future__ import annotations

import re

# Ported from com.cloudera.fce.security.secscore.SecScore.fixXmlIssues (Java)


def fix_xml_issues(xml: str) -> str:
    """Sanitize CM export XML: strip noisy safety-valve blobs and fix escaped markup."""
    s = xml
    s = re.sub(
        r"(<name>hadoop_metrics2_safety_valve</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(r"(?:([^=:]|^))(&lt;)(/?[A-Za-z])", r"\1<\3", s)
    s = re.sub(r"&lt;?[\w.-]*?>", "", s)
    s = s.replace("&gt;", ">")
    s = re.sub(r"&#xd;", "", s)
    s = re.sub(r"(&lt;)(!---?[\S\s]*?-->)", r"<\2", s)
    s = re.sub(
        r"((<)|(&lt;))([\w.-]*)( ![\w.-_]*)(>)"
        r"([\s\w.-/]+)((<)|(&lt;))(/[\w.-]*>)",
        r"<\4>\7<\11",
        s,
    )
    s = re.sub(r"(//)(<)([\w.-]*>:)", r"\1&lt;\3", s)
    s = re.sub(r"(<[\w.-]*)@([\w.-]*)(>)", r"\1\2/\3", s)
    s = re.sub(
        r"(<name>banner_html</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>CUSTOM_BANNER_HTML</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>agent_config_file</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>agent_morphlines_conf_file</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>agent_grok_dictionary_conf_file</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>morphlines_conf_file</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>alertpublisher_email_(header|footer)</name><value>)[\s\S]*?(</value>)",
        r"\1\3",
        s,
    )
    s = re.sub(
        r"(<name>smon_derived_configs_safety_valve</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>ldap_username_pattern</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>sdc-security.policy_role_safety_valve</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(
        r"(<name>service_triggers</name><value>)[\s\S]*?(</value>)",
        r"\1\2",
        s,
    )
    s = re.sub(r"banner_top_html(\s)?=(')?.*?('|</value>|\n)", r"\3", s)
    s = re.sub(r"login_splash_html(\s)?=.*?('|</value>|\n)", r"\2", s)
    s = re.sub(r"(<[A-Za-z]*\s+name=)(REDACTED)\n", r'\1"\2" />\n', s)
    s = s.replace("&lt;/value>", "</value>")
    s = s.replace("&lt;/description>", "</description>")
    return s
