from fastapi import APIRouter, Depends
from database import get_db
from security import get_current_user

router = APIRouter(prefix="/articles")


@router.get("/")
def list_articles(db=Depends(get_db)):
    return db.all("articles")


@router.post("/")
def create_article(title: str, db=Depends(get_db), user=Depends(get_current_user)):
    return db.insert("articles", title=title, author=user.id)


@router.put("/{article_id}")
def update_article(article_id: int, title: str, db=Depends(get_db), user=Depends(get_current_user)):
    return db.update("articles", article_id, title=title)
