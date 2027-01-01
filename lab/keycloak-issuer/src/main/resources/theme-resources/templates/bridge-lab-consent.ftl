<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
    <#if section = "header">
        Connect your assistant
    <#elseif section = "form">
        <p>Choose one shared workspace connection. You can disconnect it later.</p>
        <form method="post" action="${url.loginAction}">
            <#list bridgeChoices as choice>
                <label><input type="radio" name="bridge_connection" value="${choice.connection}" required> ${choice.alias}</label>
            </#list>
            <button type="submit" name="bridge_accept" value="yes">Connect</button>
        </form>
    </#if>
</@layout.registrationLayout>
