from django.http import HttpResponse
from django.utils.html import escape
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o-mini")


def summary_view(request):
    page_text = request.POST.get("page", "")
    answer = llm.invoke("Summarize this page:\n" + page_text)
    html = "<div class='summary'>" + escape(answer.content) + "</div>"
    return HttpResponse(html)
